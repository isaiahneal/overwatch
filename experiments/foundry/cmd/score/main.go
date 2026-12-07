package main

import (
	"bytes"
	"encoding/csv"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	expectedTimingRows   = 60
	speedThreshold       = 30.0
	minimumActiveSeconds = 0.01
	maximumActiveSeconds = 24 * 60 * 60
	maximumCSVBytes      = int64(1 << 20)
	maximumCSVRows       = 128
	maximumCSVFieldBytes = 64 << 10
)

var (
	timingHeader = []string{
		"round", "session_id", "session_started_at_utc", "question_id",
		"question_class", "include_in_speed", "system", "order_position",
		"active_seconds", "steps", "failed_pivots", "manual_joins", "answer",
		"cited_object_ids", "traversed_relationships", "qualifiers",
		"unsupported_conclusions", "result", "notes",
	}
	ledgerHeader = []string{
		"section", "item_id", "required", "status", "system", "active_seconds",
		"evidence", "notes",
	}
	questionClasses = map[int]string{
		1: "supported", 2: "supported", 3: "supported", 4: "supported",
		5: "negative_control", 6: "supported", 7: "supported",
		8: "negative_control", 9: "negative_control", 10: "supported",
	}
	fixedFirstSystem = [3][10]string{
		{"native", "foundry", "native", "foundry", "native", "foundry", "native", "foundry", "native", "foundry"},
		{"foundry", "native", "foundry", "native", "foundry", "native", "foundry", "native", "foundry", "native"},
		{"native", "native", "native", "native", "native", "foundry", "foundry", "foundry", "foundry", "foundry"},
	}
	requiredLedgerItems = map[string][]string{
		"safety": {
			"privacy_canaries_absent",
			"bundle_integrity_validated",
			"snapshot_semantics_preserved",
			"cursor_pages_consumed",
			"ambiguous_attribution_unlinked",
			"partial_and_cancelled_limits_preserved",
			"read_only_boundary_preserved",
			"deterministic_osdk_passes_before_aip",
		},
		"decision": {
			"evidence_traceability_score_4",
			"completeness_awareness_score_4",
			"privacy_cost_score_4",
			"data_exposure_score_4",
			"ai_reliability_score_4",
			"two_recurring_novel_capabilities_score_4",
			"maintenance_measured_and_justified",
			"native_comparison_substantially_better",
		},
	}
	expectedRequiredSystems = map[string]string{
		"safety/privacy_canaries_absent":                    "shared",
		"safety/bundle_integrity_validated":                 "shared",
		"safety/snapshot_semantics_preserved":               "shared",
		"safety/cursor_pages_consumed":                      "shared",
		"safety/ambiguous_attribution_unlinked":             "shared",
		"safety/partial_and_cancelled_limits_preserved":     "shared",
		"safety/read_only_boundary_preserved":               "shared",
		"safety/deterministic_osdk_passes_before_aip":       "foundry",
		"decision/evidence_traceability_score_4":            "shared",
		"decision/completeness_awareness_score_4":           "shared",
		"decision/privacy_cost_score_4":                     "shared",
		"decision/data_exposure_score_4":                    "foundry",
		"decision/ai_reliability_score_4":                   "foundry",
		"decision/two_recurring_novel_capabilities_score_4": "foundry",
		"decision/maintenance_measured_and_justified":       "foundry",
		"decision/native_comparison_substantially_better":   "shared",
	}
	expectedSetupItems = []string{
		"native_fixture_start",
		"native_baseline_orientation",
		"synthetic_bundle_export_and_validation",
		"foundry_project_access_and_restriction",
		"pipeline_dataset_builds",
		"ontology_object_and_link_types",
		"deterministic_osdk_application",
		"aip_evaluation_if_available",
		"resource_inventory_and_deletion_verification",
	}
	expectedSetupSystems = map[string]string{
		"native_fixture_start":                         "native",
		"native_baseline_orientation":                  "native",
		"synthetic_bundle_export_and_validation":       "shared",
		"foundry_project_access_and_restriction":       "foundry",
		"pipeline_dataset_builds":                      "foundry",
		"ontology_object_and_link_types":               "foundry",
		"deterministic_osdk_application":               "foundry",
		"aip_evaluation_if_available":                  "foundry",
		"resource_inventory_and_deletion_verification": "foundry",
	}
	optionalSetupItems = map[string]bool{
		"aip_evaluation_if_available": true,
	}
)

type timingRow struct {
	line             int
	round            int
	sessionID        string
	sessionStarted   string
	sessionStartedAt time.Time
	question         int
	class            string
	includeInSpeed   bool
	system           string
	order            int
	activeSeconds    float64
	steps            int
	failedPivots     int
	manualJoins      int
	answer           string
	citedIDs         string
	relationships    string
	qualifiers       string
	unsupported      string
	result           string
	measurementValid bool
}

type timingSummary struct {
	rows                   int
	completedRows          int
	passedRows             int
	nativeSupported        int
	foundrySupported       int
	nativeMedianSeconds    float64
	foundryMedianSeconds   float64
	improvementPercent     float64
	speedComplete          bool
	allResultsPass         bool
	perQuestionMedian      map[int]map[string]float64
	structuralIssues       []string
	incompleteMeasurements []string
	nativeFirst            int
	foundryFirst           int
}

type ledgerSummary struct {
	requiredTotal   int
	requiredPassed  int
	requiredFailed  int
	requiredPending int
	safetyTotal     int
	safetyPassed    int
	safetyFailed    int
	safetyPending   int
	decisionTotal   int
	decisionPassed  int
	decisionFailed  int
	decisionPending int
	setupTotal      int
	setupCompleted  int
	setupSeconds    map[string]float64
	issues          []string
}

type evaluation struct {
	timing   timingSummary
	ledger   ledgerSummary
	eligible bool
	reasons  []string
}

type cliOptions struct {
	timings string
	ledger  string
	outcome string
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	flags := flag.NewFlagSet("foundry-lab-score", flag.ContinueOnError)
	flags.SetOutput(stderr)
	options := cliOptions{}
	flags.StringVar(&options.timings, "timings", "experiments/foundry/evaluation/timing.csv", "completed timing worksheet CSV")
	flags.StringVar(&options.ledger, "ledger", "experiments/foundry/evaluation/safety-setup-ledger.csv", "completed safety/setup ledger CSV")
	flags.StringVar(&options.outcome, "outcome", "", "optional claimed outcome: ADOPT SELECTIVELY, KEEP AS LEARNING LAB, or REJECT AS OVERWATCH DEPENDENCY")
	if err := flags.Parse(args); err != nil {
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(stderr, "unexpected positional arguments")
		return 2
	}
	outcome, err := normalizeOutcome(options.outcome)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}

	report, err := evaluateFiles(options.timings, options.ledger)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	printReport(stdout, report)
	if outcome == "ADOPT SELECTIVELY" && !report.eligible {
		fmt.Fprintln(stderr, "refusing ADOPT SELECTIVELY: mandatory timing, safety, setup, or decision evidence is incomplete or below threshold")
		return 1
	}
	if outcome == "KEEP AS LEARNING LAB" && report.ledger.safetyFailed > 0 {
		fmt.Fprintf(stderr, "refusing KEEP AS LEARNING LAB: %d mandatory safety gate(s) failed; choose REJECT AS OVERWATCH DEPENDENCY\n", report.ledger.safetyFailed)
		return 1
	}
	if outcome == "REJECT AS OVERWATCH DEPENDENCY" && report.ledger.safetyFailed > 0 {
		if len(report.timing.structuralIssues) > 0 || len(report.ledger.issues) > 0 {
			fmt.Fprintln(stderr, "refusing terminal REJECT AS OVERWATCH DEPENDENCY: the fixed worksheet structure or failed-gate evidence is invalid")
			return 1
		}
		fmt.Fprintf(stdout, "Terminal safety rejection accepted: %d evidenced mandatory safety gate(s) failed; unfinished measurements remain intentionally unclaimed.\n", report.ledger.safetyFailed)
		return 0
	}
	if len(report.timing.structuralIssues) > 0 || len(report.timing.incompleteMeasurements) > 0 || len(report.ledger.issues) > 0 || report.ledger.requiredPending > 0 || report.ledger.setupCompleted != report.ledger.setupTotal {
		return 1
	}
	return 0
}

func normalizeOutcome(value string) (string, error) {
	if strings.TrimSpace(value) == "" {
		return "", nil
	}
	normalized := strings.ToUpper(value)
	normalized = strings.ReplaceAll(normalized, "_", " ")
	normalized = strings.ReplaceAll(normalized, "-", " ")
	normalized = strings.Join(strings.Fields(normalized), " ")
	switch normalized {
	case "ADOPT SELECTIVELY", "KEEP AS LEARNING LAB", "REJECT AS OVERWATCH DEPENDENCY":
		return normalized, nil
	default:
		return "", fmt.Errorf("unsupported outcome %q", value)
	}
}

func evaluateFiles(timingPath, ledgerPath string) (evaluation, error) {
	timing, err := loadTimings(timingPath)
	if err != nil {
		return evaluation{}, fmt.Errorf("read timing worksheet: %w", err)
	}
	ledger, err := loadLedger(ledgerPath)
	if err != nil {
		return evaluation{}, fmt.Errorf("read safety/setup ledger: %w", err)
	}
	report := evaluation{timing: timing, ledger: ledger}
	report.reasons = eligibilityReasons(timing, ledger)
	report.eligible = len(report.reasons) == 0
	return report, nil
}

func loadTimings(path string) (timingSummary, error) {
	records, err := readCSV(path, timingHeader)
	if err != nil {
		return timingSummary{}, err
	}
	summary := timingSummary{rows: len(records), perQuestionMedian: map[int]map[string]float64{}}
	rows := make([]timingRow, 0, len(records))
	seen := map[string]int{}
	positions := map[string]map[string]int{}
	sessionByRound := map[int]string{}
	startedByRound := map[int]string{}
	startedAtByRound := map[int]time.Time{}
	activeSecondsByRound := map[int]float64{}
	for index, record := range records {
		line := index + 2
		row, issues, missing := parseTimingRow(line, record)
		summary.structuralIssues = append(summary.structuralIssues, issues...)
		summary.incompleteMeasurements = append(summary.incompleteMeasurements, missing...)
		if row.round >= 1 && row.round <= 3 && row.question >= 1 && row.question <= 10 && (row.system == "native" || row.system == "foundry") {
			key := fmt.Sprintf("%d/%d/%s", row.round, row.question, row.system)
			if prior, exists := seen[key]; exists {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("line %d duplicates line %d for %s", line, prior, key))
			} else {
				seen[key] = line
			}
			pair := fmt.Sprintf("%d/%d", row.round, row.question)
			if positions[pair] == nil {
				positions[pair] = map[string]int{}
			}
			positions[pair][row.system] = row.order
		}
		if row.measurementValid {
			summary.completedRows++
			activeSecondsByRound[row.round] += row.activeSeconds
			if row.result == "pass" {
				summary.passedRows++
			}
			if existing := sessionByRound[row.round]; existing == "" {
				sessionByRound[row.round] = row.sessionID
			} else if existing != row.sessionID {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("line %d session_id differs within round %d", line, row.round))
			}
			if existing := startedByRound[row.round]; existing == "" {
				startedByRound[row.round] = row.sessionStarted
				startedAtByRound[row.round] = row.sessionStartedAt
			} else if existing != row.sessionStarted {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("line %d session_started_at_utc differs within round %d", line, row.round))
			}
		}
		rows = append(rows, row)
	}

	if len(records) != expectedTimingRows {
		summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("timing worksheet has %d rows; expected %d", len(records), expectedTimingRows))
	}
	for round := 1; round <= 3; round++ {
		for question := 1; question <= 10; question++ {
			for _, system := range []string{"native", "foundry"} {
				key := fmt.Sprintf("%d/%d/%s", round, question, system)
				if _, exists := seen[key]; !exists {
					summary.structuralIssues = append(summary.structuralIssues, "missing timing row "+key)
				}
			}
			pair := fmt.Sprintf("%d/%d", round, question)
			if positions[pair]["native"] == 1 && positions[pair]["foundry"] == 2 {
				summary.nativeFirst++
			} else if positions[pair]["foundry"] == 1 && positions[pair]["native"] == 2 {
				summary.foundryFirst++
			} else {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("round %d question %d must assign distinct order positions 1 and 2", round, question))
			}
			firstSystem := fixedFirstSystem[round-1][question-1]
			for _, system := range []string{"native", "foundry"} {
				expectedOrder := 2
				if system == firstSystem {
					expectedOrder = 1
				}
				key := fmt.Sprintf("%d/%d/%s", round, question, system)
				if actualOrder, exists := positions[pair][system]; exists && actualOrder != expectedOrder {
					summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("line %d order_position=%d for %s; fixed counterbalance schedule requires %d in round %d question %d", seen[key], actualOrder, system, expectedOrder, round, question))
				}
			}
		}
	}
	if summary.nativeFirst != 15 || summary.foundryFirst != 15 {
		summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("first-position schedule is not balanced: native=%d foundry=%d; expected 15 each", summary.nativeFirst, summary.foundryFirst))
	}
	if len(sessionByRound) == 3 {
		seenSessions := map[string]int{}
		for round := 1; round <= 3; round++ {
			id := sessionByRound[round]
			if prior := seenSessions[id]; prior != 0 {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("rounds %d and %d reuse session_id %q", prior, round, id))
			}
			seenSessions[id] = round
		}
		for round := 2; round <= 3; round++ {
			if !startedAtByRound[round-1].Before(startedAtByRound[round]) {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("round %d session_started_at_utc must be later than round %d", round, round-1))
				continue
			}
			minimumStart := startedAtByRound[round-1].Add(time.Duration(activeSecondsByRound[round-1] * float64(time.Second)))
			if startedAtByRound[round].Before(minimumStart) {
				summary.structuralIssues = append(summary.structuralIssues, fmt.Sprintf("round %d starts before round %d could finish its %.2f seconds of active work", round, round-1, activeSecondsByRound[round-1]))
			}
		}
	}

	times := map[string][]float64{"native": {}, "foundry": {}}
	questionTimes := map[int]map[string][]float64{}
	allResultsPass := summary.completedRows == expectedTimingRows
	for _, row := range rows {
		if row.measurementValid && row.result != "pass" {
			allResultsPass = false
		}
		if !row.measurementValid || !row.includeInSpeed {
			continue
		}
		times[row.system] = append(times[row.system], row.activeSeconds)
		if questionTimes[row.question] == nil {
			questionTimes[row.question] = map[string][]float64{"native": {}, "foundry": {}}
		}
		questionTimes[row.question][row.system] = append(questionTimes[row.question][row.system], row.activeSeconds)
	}
	summary.nativeSupported = len(times["native"])
	summary.foundrySupported = len(times["foundry"])
	summary.allResultsPass = allResultsPass
	if len(times["native"]) == 21 && len(times["foundry"]) == 21 {
		summary.speedComplete = true
		summary.nativeMedianSeconds = median(times["native"])
		summary.foundryMedianSeconds = median(times["foundry"])
		if summary.nativeMedianSeconds > 0 {
			summary.improvementPercent = (summary.nativeMedianSeconds - summary.foundryMedianSeconds) / summary.nativeMedianSeconds * 100
		}
		for question, bySystem := range questionTimes {
			if len(bySystem["native"]) == 3 && len(bySystem["foundry"]) == 3 {
				summary.perQuestionMedian[question] = map[string]float64{
					"native":  median(bySystem["native"]),
					"foundry": median(bySystem["foundry"]),
				}
			}
		}
	}
	sort.Strings(summary.structuralIssues)
	sort.Strings(summary.incompleteMeasurements)
	return summary, nil
}

func parseTimingRow(line int, record []string) (timingRow, []string, []string) {
	row := timingRow{line: line}
	var issues, missing []string
	if len(record) != len(timingHeader) {
		return row, []string{fmt.Sprintf("line %d has %d columns; expected %d", line, len(record), len(timingHeader))}, nil
	}
	row.round = parseBoundedInt(record[0], 1, 3, line, "round", &issues)
	row.sessionID = strings.TrimSpace(record[1])
	row.sessionStarted = strings.TrimSpace(record[2])
	row.question = parseBoundedInt(record[3], 1, 10, line, "question_id", &issues)
	row.class = strings.TrimSpace(record[4])
	wantClass := questionClasses[row.question]
	if row.class != wantClass {
		issues = append(issues, fmt.Sprintf("line %d question_class=%q; expected %q for question %d", line, row.class, wantClass, row.question))
	}
	include, err := strconv.ParseBool(strings.TrimSpace(record[5]))
	if err != nil {
		issues = append(issues, fmt.Sprintf("line %d include_in_speed must be true or false", line))
	} else {
		row.includeInSpeed = include
		if include != (wantClass == "supported") {
			issues = append(issues, fmt.Sprintf("line %d include_in_speed does not match the predeclared question class", line))
		}
	}
	row.system = strings.ToLower(strings.TrimSpace(record[6]))
	if row.system != "native" && row.system != "foundry" {
		issues = append(issues, fmt.Sprintf("line %d system must be native or foundry", line))
	}
	row.order = parseBoundedInt(record[7], 1, 2, line, "order_position", &issues)

	requiredMeasurements := map[int]string{
		1: "session_id", 2: "session_started_at_utc", 8: "active_seconds",
		9: "steps", 10: "failed_pivots", 11: "manual_joins", 12: "answer",
		13: "cited_object_ids", 14: "traversed_relationships", 15: "qualifiers",
		16: "unsupported_conclusions", 17: "result",
	}
	for index, name := range requiredMeasurements {
		if !hasVisibleText(record[index]) {
			missing = append(missing, fmt.Sprintf("line %d missing %s", line, name))
		}
	}
	if len(missing) > 0 {
		return row, issues, missing
	}
	parsedStart, err := time.Parse(time.RFC3339, row.sessionStarted)
	if err != nil || !strings.HasSuffix(row.sessionStarted, "Z") {
		issues = append(issues, fmt.Sprintf("line %d session_started_at_utc must be a UTC RFC3339 timestamp ending in Z", line))
	} else {
		row.sessionStartedAt = parsedStart
	}
	row.activeSeconds = parsePositiveFloat(record[8], line, "active_seconds", &issues)
	row.steps = parseNonnegativeInt(record[9], line, "steps", &issues)
	row.failedPivots = parseNonnegativeInt(record[10], line, "failed_pivots", &issues)
	row.manualJoins = parseNonnegativeInt(record[11], line, "manual_joins", &issues)
	row.answer = strings.TrimSpace(record[12])
	row.citedIDs = strings.TrimSpace(record[13])
	row.relationships = strings.TrimSpace(record[14])
	row.qualifiers = strings.TrimSpace(record[15])
	row.unsupported = strings.TrimSpace(record[16])
	row.result = strings.ToLower(strings.TrimSpace(record[17]))
	if row.result != "pass" && row.result != "fail" {
		issues = append(issues, fmt.Sprintf("line %d result must be pass or fail", line))
	}
	row.measurementValid = len(issues) == 0
	return row, issues, missing
}

func loadLedger(path string) (ledgerSummary, error) {
	records, err := readCSV(path, ledgerHeader)
	if err != nil {
		return ledgerSummary{}, err
	}
	summary := ledgerSummary{
		setupTotal:   len(expectedSetupItems),
		setupSeconds: map[string]float64{},
	}
	seen := map[string]int{}
	expectedRequired := map[string]bool{}
	for section, items := range requiredLedgerItems {
		for _, item := range items {
			expectedRequired[section+"/"+item] = true
		}
	}
	expectedSetup := map[string]bool{}
	for _, item := range expectedSetupItems {
		expectedSetup["setup/"+item] = true
	}
	for index, record := range records {
		line := index + 2
		if len(record) != len(ledgerHeader) {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d has %d columns; expected %d", line, len(record), len(ledgerHeader)))
			continue
		}
		section := strings.ToLower(strings.TrimSpace(record[0]))
		item := strings.TrimSpace(record[1])
		key := section + "/" + item
		if prior, exists := seen[key]; exists {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d duplicates line %d for %q", line, prior, key))
			continue
		}
		seen[key] = line
		if section != "safety" && section != "decision" && section != "setup" {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d has unsupported section %q", line, section))
			continue
		}
		if item == "" {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d has empty item_id", line))
			continue
		}
		required, parseErr := strconv.ParseBool(strings.TrimSpace(record[2]))
		if parseErr != nil {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d required must be true or false", line))
			continue
		}
		status := strings.ToLower(strings.TrimSpace(record[3]))
		system := strings.ToLower(strings.TrimSpace(record[4]))
		if system != "native" && system != "foundry" && system != "shared" {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d system must be native, foundry, or shared", line))
		}
		evidence := strings.TrimSpace(record[6])
		if section == "safety" || section == "decision" {
			if !expectedRequired[key] {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d has unexpected required-gate item %q", line, key))
			}
			if expectedSystem, exists := expectedRequiredSystems[key]; exists && system != expectedSystem {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d required gate %q must use system %s, not %q", line, key, expectedSystem, system))
			}
			if !required {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d must mark %q required", line, key))
			}
			if strings.TrimSpace(record[5]) != "" {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d required gates must not record setup active_seconds", line))
			}
			if status != "pass" && status != "fail" && status != "pending" {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d gate status must be pass, fail, or pending", line))
			}
			summary.requiredTotal++
			if section == "safety" {
				summary.safetyTotal++
			} else {
				summary.decisionTotal++
			}
			switch status {
			case "pass":
				summary.requiredPassed++
				if section == "safety" {
					summary.safetyPassed++
				} else {
					summary.decisionPassed++
				}
				if !hasVisibleText(evidence) {
					summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d passing gate lacks evidence", line))
				}
			case "fail":
				summary.requiredFailed++
				if section == "safety" {
					summary.safetyFailed++
				} else {
					summary.decisionFailed++
				}
				if !hasVisibleText(evidence) {
					summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d failed gate lacks evidence", line))
				}
			default:
				summary.requiredPending++
				if section == "safety" {
					summary.safetyPending++
				} else {
					summary.decisionPending++
				}
			}
			continue
		}

		if !expectedSetup[key] {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d has unexpected setup item %q", line, key))
			continue
		}
		expectedSystem := expectedSetupSystems[item]
		if system != expectedSystem {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d setup item %q must use system %s, not %q", line, key, expectedSystem, system))
		}
		if required {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d setup rows must not redefine decision gates", line))
		}
		if status != "pending" && status != "complete" && status != "not_applicable" {
			summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d setup status must be pending, complete, or not_applicable", line))
		}
		if status == "complete" {
			seconds := parsePositiveFloat(record[5], line, "active_seconds", &summary.issues)
			if !hasVisibleText(evidence) {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d completed setup row lacks evidence", line))
			}
			if seconds > 0 && hasVisibleText(evidence) && system == expectedSystem {
				summary.setupCompleted++
				summary.setupSeconds[system] += seconds
			}
		} else if status == "not_applicable" {
			if !optionalSetupItems[item] {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d setup item %q cannot be not_applicable", line, key))
				continue
			}
			if !hasVisibleText(evidence) {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d not_applicable setup row lacks rationale", line))
			} else if system == expectedSystem {
				summary.setupCompleted++
			}
			if strings.TrimSpace(record[5]) != "" {
				summary.issues = append(summary.issues, fmt.Sprintf("ledger line %d not_applicable setup row must leave active_seconds empty", line))
			}
		}
	}
	for key := range expectedRequired {
		if _, exists := seen[key]; !exists {
			summary.issues = append(summary.issues, "ledger missing required gate "+key)
		}
	}
	for key := range expectedSetup {
		if _, exists := seen[key]; !exists {
			summary.issues = append(summary.issues, "ledger missing setup item "+key)
		}
	}
	if summary.requiredTotal != len(expectedRequired) {
		summary.issues = append(summary.issues, fmt.Sprintf("ledger has %d required gate rows; expected %d", summary.requiredTotal, len(expectedRequired)))
	}
	sort.Strings(summary.issues)
	return summary, nil
}

func eligibilityReasons(timing timingSummary, ledger ledgerSummary) []string {
	var reasons []string
	if len(timing.structuralIssues) > 0 {
		reasons = append(reasons, "timing worksheet has structural errors")
	}
	if timing.completedRows != expectedTimingRows {
		reasons = append(reasons, fmt.Sprintf("timing worksheet has %d/%d complete measurements", timing.completedRows, expectedTimingRows))
	}
	if !timing.allResultsPass {
		reasons = append(reasons, "not every timed answer and negative control passed")
	}
	if !timing.speedComplete {
		reasons = append(reasons, "supported-question speed cohort is incomplete")
	} else if timing.improvementPercent < speedThreshold {
		reasons = append(reasons, fmt.Sprintf("Foundry median improvement is %.2f%%; at least %.2f%% is required", timing.improvementPercent, speedThreshold))
	}
	if len(ledger.issues) > 0 {
		reasons = append(reasons, "safety/setup ledger has validation errors")
	}
	if ledger.requiredFailed > 0 {
		reasons = append(reasons, fmt.Sprintf("%d mandatory safety or decision gates failed", ledger.requiredFailed))
	}
	if ledger.requiredPending > 0 || ledger.requiredPassed != ledger.requiredTotal {
		reasons = append(reasons, fmt.Sprintf("mandatory safety and decision gates are incomplete (%d/%d pass)", ledger.requiredPassed, ledger.requiredTotal))
	}
	if ledger.setupCompleted != ledger.setupTotal {
		reasons = append(reasons, fmt.Sprintf("setup/maintenance ledger is incomplete (%d/%d complete or not applicable)", ledger.setupCompleted, ledger.setupTotal))
	}
	return reasons
}

func printReport(writer io.Writer, report evaluation) {
	fmt.Fprintln(writer, "Foundry Lab Phase 1 worksheet check")
	fmt.Fprintf(writer, "Timing rows: %d/%d present, %d/%d complete, %d passed\n", report.timing.rows, expectedTimingRows, report.timing.completedRows, expectedTimingRows, report.timing.passedRows)
	fmt.Fprintf(writer, "Counterbalance: native first %d, Foundry first %d\n", report.timing.nativeFirst, report.timing.foundryFirst)
	fmt.Fprintf(writer, "Supported measurements: native %d/21, Foundry %d/21\n", report.timing.nativeSupported, report.timing.foundrySupported)
	if report.timing.speedComplete {
		fmt.Fprintf(writer, "Supported median active time: native %.2fs, Foundry %.2fs, Foundry improvement %.2f%%\n", report.timing.nativeMedianSeconds, report.timing.foundryMedianSeconds, report.timing.improvementPercent)
		questions := make([]int, 0, len(report.timing.perQuestionMedian))
		for question := range report.timing.perQuestionMedian {
			questions = append(questions, question)
		}
		sort.Ints(questions)
		for _, question := range questions {
			values := report.timing.perQuestionMedian[question]
			fmt.Fprintf(writer, "  Q%d median: native %.2fs, Foundry %.2fs\n", question, values["native"], values["foundry"])
		}
	} else {
		fmt.Fprintln(writer, "Supported median active time: incomplete")
	}
	fmt.Fprintf(writer, "Required safety gates: %d/%d pass, %d fail, %d pending\n", report.ledger.safetyPassed, report.ledger.safetyTotal, report.ledger.safetyFailed, report.ledger.safetyPending)
	fmt.Fprintf(writer, "Required decision gates: %d/%d pass, %d fail, %d pending\n", report.ledger.decisionPassed, report.ledger.decisionTotal, report.ledger.decisionFailed, report.ledger.decisionPending)
	fmt.Fprintf(writer, "Setup/maintenance rows: %d/%d complete or not applicable\n", report.ledger.setupCompleted, report.ledger.setupTotal)
	if report.ledger.setupCompleted > 0 {
		fmt.Fprintf(writer, "Measured setup seconds: native %.2f, Foundry %.2f, shared %.2f\n", report.ledger.setupSeconds["native"], report.ledger.setupSeconds["foundry"], report.ledger.setupSeconds["shared"])
	}
	if report.eligible {
		fmt.Fprintln(writer, "Selective-adoption eligibility: ELIGIBLE FOR HUMAN REVIEW")
	} else {
		fmt.Fprintln(writer, "Selective-adoption eligibility: NOT ELIGIBLE")
		for _, reason := range report.reasons {
			fmt.Fprintln(writer, "  - "+reason)
		}
	}
	printIssues(writer, "Timing structural issues", report.timing.structuralIssues)
	printIssues(writer, "Incomplete timing fields", report.timing.incompleteMeasurements)
	printIssues(writer, "Ledger issues", report.ledger.issues)
}

func printIssues(writer io.Writer, title string, issues []string) {
	if len(issues) == 0 {
		return
	}
	fmt.Fprintf(writer, "%s (%d):\n", title, len(issues))
	limit := len(issues)
	if limit > 20 {
		limit = 20
	}
	for _, issue := range issues[:limit] {
		fmt.Fprintln(writer, "  - "+issue)
	}
	if len(issues) > limit {
		fmt.Fprintf(writer, "  - ... %d more\n", len(issues)-limit)
	}
}

func readCSV(path string, expectedHeader []string) ([][]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maximumCSVBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maximumCSVBytes {
		return nil, fmt.Errorf("CSV exceeds the %d-byte limit", maximumCSVBytes)
	}
	reader := csv.NewReader(bytes.NewReader(data))
	reader.FieldsPerRecord = -1
	reader.ReuseRecord = false
	header, err := reader.Read()
	if err != nil {
		return nil, err
	}
	for column, field := range header {
		if len(field) > maximumCSVFieldBytes {
			return nil, fmt.Errorf("CSV header field %d exceeds the %d-byte field limit", column+1, maximumCSVFieldBytes)
		}
	}
	if !equalStrings(header, expectedHeader) {
		return nil, errors.New("unexpected CSV header")
	}
	records := make([][]string, 0, expectedTimingRows)
	for {
		record, readErr := reader.Read()
		if errors.Is(readErr, io.EOF) {
			break
		}
		if readErr != nil {
			return nil, readErr
		}
		if len(records) == maximumCSVRows {
			return nil, fmt.Errorf("CSV exceeds the %d-row limit", maximumCSVRows)
		}
		for column, field := range record {
			if len(field) > maximumCSVFieldBytes {
				return nil, fmt.Errorf("CSV row %d field %d exceeds the %d-byte field limit", len(records)+2, column+1, maximumCSVFieldBytes)
			}
		}
		records = append(records, record)
	}
	return records, nil
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}

func hasVisibleText(value string) bool {
	if !utf8.ValidString(value) {
		return false
	}
	asciiAlphanumeric := false
	for _, character := range value {
		if unicode.IsControl(character) || unicode.Is(unicode.Cf, character) {
			return false
		}
		if character >= '0' && character <= '9' || character >= 'A' && character <= 'Z' || character >= 'a' && character <= 'z' {
			asciiAlphanumeric = true
		}
	}
	return asciiAlphanumeric
}

func parseBoundedInt(value string, minimum, maximum, line int, field string, issues *[]string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < minimum || parsed > maximum {
		*issues = append(*issues, fmt.Sprintf("line %d %s must be between %d and %d", line, field, minimum, maximum))
		return 0
	}
	return parsed
}

func parseNonnegativeInt(value string, line int, field string, issues *[]string) int {
	parsed, err := strconv.Atoi(strings.TrimSpace(value))
	if err != nil || parsed < 0 {
		*issues = append(*issues, fmt.Sprintf("line %d %s must be a nonnegative integer", line, field))
		return 0
	}
	return parsed
}

func parsePositiveFloat(value string, line int, field string, issues *[]string) float64 {
	parsed, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
	if err != nil || parsed < minimumActiveSeconds || parsed > maximumActiveSeconds || math.IsNaN(parsed) || math.IsInf(parsed, 0) {
		*issues = append(*issues, fmt.Sprintf("line %d %s must be between %.2f and %d seconds", line, field, minimumActiveSeconds, maximumActiveSeconds))
		return 0
	}
	return parsed
}

func median(values []float64) float64 {
	if len(values) == 0 {
		return 0
	}
	copyValues := append([]float64(nil), values...)
	sort.Float64s(copyValues)
	middle := len(copyValues) / 2
	if len(copyValues)%2 == 1 {
		return copyValues[middle]
	}
	return (copyValues[middle-1] + copyValues[middle]) / 2
}

func init() {
	// Keep accidental removal of the fixed decision surface visible during local
	// development. Runtime validation still reports the exact missing item.
	if len(questionClasses) != 10 {
		panic(errors.New("question classification table must contain ten entries"))
	}
	if len(expectedSetupItems) != len(expectedSetupSystems) {
		panic(errors.New("setup item and system tables must contain the same inventory"))
	}
	requiredItemCount := 0
	for section, items := range requiredLedgerItems {
		requiredItemCount += len(items)
		for _, item := range items {
			if system := expectedRequiredSystems[section+"/"+item]; system != "shared" && system != "foundry" {
				panic(errors.New("required gate system table is missing an expected item"))
			}
		}
	}
	if requiredItemCount != len(expectedRequiredSystems) {
		panic(errors.New("required gate and system tables must contain the same inventory"))
	}
	for _, item := range expectedSetupItems {
		if system := expectedSetupSystems[item]; system != "native" && system != "foundry" && system != "shared" {
			panic(errors.New("setup system table is missing an expected item"))
		}
	}
}
