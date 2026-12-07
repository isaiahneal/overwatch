package main

import (
	"bytes"
	"encoding/csv"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrackedTemplatesHaveCompleteFixedScaffolding(t *testing.T) {
	timing, err := loadTimings(filepath.Join("..", "..", "evaluation", "timing-template.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if timing.rows != expectedTimingRows || len(timing.structuralIssues) != 0 {
		t.Fatalf("timing template rows=%d structural=%v", timing.rows, timing.structuralIssues)
	}
	if timing.nativeFirst != 15 || timing.foundryFirst != 15 {
		t.Fatalf("counterbalance native=%d foundry=%d", timing.nativeFirst, timing.foundryFirst)
	}
	if timing.completedRows != 0 || len(timing.incompleteMeasurements) == 0 {
		t.Fatalf("blank timing template unexpectedly complete: completed=%d missing=%d", timing.completedRows, len(timing.incompleteMeasurements))
	}

	ledger, err := loadLedger(filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.issues) != 0 || ledger.requiredTotal != 16 || ledger.requiredPending != 16 || ledger.setupTotal != 9 {
		t.Fatalf("ledger template summary=%+v", ledger)
	}
}

func TestCompleteEvidenceComputesMediansAndEligibility(t *testing.T) {
	timingPath := completedTimingFixture(t)
	ledgerPath := completedLedgerFixture(t)
	report, err := evaluateFiles(timingPath, ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if !report.eligible || len(report.reasons) != 0 {
		t.Fatalf("complete passing evidence not eligible: %+v", report.reasons)
	}
	if report.timing.completedRows != 60 || report.timing.nativeSupported != 21 || report.timing.foundrySupported != 21 {
		t.Fatalf("unexpected completion summary: %+v", report.timing)
	}
	if math.Abs(report.timing.nativeMedianSeconds-100) > 0.001 || math.Abs(report.timing.foundryMedianSeconds-60) > 0.001 || math.Abs(report.timing.improvementPercent-40) > 0.001 {
		t.Fatalf("unexpected medians: native=%f foundry=%f improvement=%f", report.timing.nativeMedianSeconds, report.timing.foundryMedianSeconds, report.timing.improvementPercent)
	}
}

func TestSelectiveAdoptionIsRefusedWhileGatesArePending(t *testing.T) {
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", completedTimingFixture(t),
		"--ledger", filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"),
		"--outcome", "ADOPT SELECTIVELY",
	}, &stdout, &stderr)
	if exitCode != 1 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
	if !strings.Contains(stderr.String(), "refusing ADOPT SELECTIVELY") || !strings.Contains(stdout.String(), "NOT ELIGIBLE") {
		t.Fatalf("missing refusal evidence stdout=%s stderr=%s", stdout.String(), stderr.String())
	}
}

func TestClaimedOutcomeFailsClosedOnSafetyFailure(t *testing.T) {
	records := completedLedgerRecords(t)
	for _, record := range records {
		if record[0] == "safety" && record[1] == "privacy_canaries_absent" {
			record[3] = "fail"
			record[6] = "synthetic privacy scan found a forbidden canary"
		}
	}
	ledgerPath := writeRecords(t, ledgerHeader, records)
	timingPath := completedTimingFixture(t)

	var keepOutput, keepErrors bytes.Buffer
	keepExit := run([]string{
		"--timings", timingPath,
		"--ledger", ledgerPath,
		"--outcome", "KEEP AS LEARNING LAB",
	}, &keepOutput, &keepErrors)
	if keepExit != 1 || !strings.Contains(keepErrors.String(), "refusing KEEP AS LEARNING LAB") {
		t.Fatalf("KEEP exit=%d stdout=%s stderr=%s", keepExit, keepOutput.String(), keepErrors.String())
	}

	var rejectOutput, rejectErrors bytes.Buffer
	rejectExit := run([]string{
		"--timings", timingPath,
		"--ledger", ledgerPath,
		"--outcome", "REJECT AS OVERWATCH DEPENDENCY",
	}, &rejectOutput, &rejectErrors)
	if rejectExit != 0 {
		t.Fatalf("REJECT exit=%d stdout=%s stderr=%s", rejectExit, rejectOutput.String(), rejectErrors.String())
	}
}

func TestEvidencedSafetyFailureAllowsEarlyTerminalRejection(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	for _, record := range records {
		if record[0] == "safety" && record[1] == "privacy_canaries_absent" {
			record[3] = "fail"
			record[6] = "bounded scan found a fixture privacy canary"
		}
	}
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", filepath.Join("..", "..", "evaluation", "timing-template.csv"),
		"--ledger", writeRecords(t, ledgerHeader, records),
		"--outcome", "REJECT AS OVERWATCH DEPENDENCY",
	}, &stdout, &stderr)
	if exitCode != 0 || !strings.Contains(stdout.String(), "Terminal safety rejection accepted") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestEarlyTerminalRejectionStillRequiresValidStructureAndEvidence(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	for _, record := range records {
		if record[0] == "safety" && record[1] == "privacy_canaries_absent" {
			record[3] = "fail"
			record[6] = "\u200b"
		}
	}
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", filepath.Join("..", "..", "evaluation", "timing-template.csv"),
		"--ledger", writeRecords(t, ledgerHeader, records),
		"--outcome", "REJECT AS OVERWATCH DEPENDENCY",
	}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "refusing terminal REJECT") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestKeepLearningLabAllowsCompletedDecisionFailure(t *testing.T) {
	records := completedLedgerRecords(t)
	for _, record := range records {
		if record[0] == "decision" && record[1] == "native_comparison_substantially_better" {
			record[3] = "fail"
			record[6] = "native Overwatch matched the measured Foundry result"
		}
	}
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", completedTimingFixture(t),
		"--ledger", writeRecords(t, ledgerHeader, records),
		"--outcome", "KEEP AS LEARNING LAB",
	}, &stdout, &stderr)
	if exitCode != 0 {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestMissingTimingCombinationIsRejected(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "timing-template.csv"))
	records = records[:len(records)-1]
	path := writeRecords(t, timingHeader, records)
	summary, err := loadTimings(path)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(summary.structuralIssues, "\n")
	if !strings.Contains(joined, "expected 60") || !strings.Contains(joined, "missing timing row 3/10/native") {
		t.Fatalf("missing-row errors=%v", summary.structuralIssues)
	}
}

func TestFixedCounterbalanceScheduleCannotBeRewritten(t *testing.T) {
	records := completedTimingRecords(t)
	for _, record := range records {
		if record[0] == "1" && (record[3] == "1" || record[3] == "2") {
			if record[7] == "1" {
				record[7] = "2"
			} else {
				record[7] = "1"
			}
		}
	}
	timingPath := writeRecords(t, timingHeader, records)
	summary, err := loadTimings(timingPath)
	if err != nil {
		t.Fatal(err)
	}
	if summary.nativeFirst != 15 || summary.foundryFirst != 15 {
		t.Fatalf("mutation did not preserve aggregate balance: native=%d foundry=%d", summary.nativeFirst, summary.foundryFirst)
	}
	if !strings.Contains(strings.Join(summary.structuralIssues, "\n"), "fixed counterbalance schedule") {
		t.Fatalf("schedule mutation was not rejected: %v", summary.structuralIssues)
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", timingPath,
		"--ledger", completedLedgerFixture(t),
		"--outcome", "ADOPT SELECTIVELY",
	}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "refusing ADOPT SELECTIVELY") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestRoundSessionStartsMustBeStrictlyChronological(t *testing.T) {
	tests := []struct {
		name  string
		start map[string]string
	}{
		{
			name:  "identical starts",
			start: map[string]string{"1": "2026-09-01T12:00:00Z", "2": "2026-09-01T12:00:00Z", "3": "2026-09-01T12:00:00Z"},
		},
		{
			name:  "reverse chronology",
			start: map[string]string{"1": "2026-09-03T12:00:00Z", "2": "2026-09-02T12:00:00Z", "3": "2026-09-01T12:00:00Z"},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records := completedTimingRecords(t)
			for _, record := range records {
				record[2] = test.start[record[0]]
			}
			var stdout, stderr bytes.Buffer
			exitCode := run([]string{
				"--timings", writeRecords(t, timingHeader, records),
				"--ledger", completedLedgerFixture(t),
				"--outcome", "ADOPT SELECTIVELY",
			}, &stdout, &stderr)
			if exitCode != 1 || !strings.Contains(stdout.String(), "session_started_at_utc must be later") {
				t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
			}
		})
	}
}

func TestRoundSessionsCannotPhysicallyOverlap(t *testing.T) {
	records := completedTimingRecords(t)
	starts := map[string]string{
		"1": "2026-09-01T12:00:00.000Z",
		"2": "2026-09-01T12:00:00.001Z",
		"3": "2026-09-01T12:00:00.002Z",
	}
	for _, record := range records {
		record[2] = starts[record[0]]
	}
	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", writeRecords(t, timingHeader, records),
		"--ledger", completedLedgerFixture(t),
		"--outcome", "ADOPT SELECTIVELY",
	}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stdout.String(), "starts before round 1 could finish") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestSetupLedgerRequiresExactFixedInventory(t *testing.T) {
	templatePath := filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv")
	tests := []struct {
		name       string
		mutate     func([][]string) [][]string
		wantIssues []string
	}{
		{
			name: "missing all setup rows",
			mutate: func(records [][]string) [][]string {
				filtered := records[:0]
				for _, record := range records {
					if record[0] != "setup" {
						filtered = append(filtered, record)
					}
				}
				return filtered
			},
			wantIssues: []string{
				"ledger missing setup item setup/native_fixture_start",
				"ledger missing setup item setup/resource_inventory_and_deletion_verification",
			},
		},
		{
			name: "missing one setup row",
			mutate: func(records [][]string) [][]string {
				filtered := records[:0]
				for _, record := range records {
					if record[0] != "setup" || record[1] != "pipeline_dataset_builds" {
						filtered = append(filtered, record)
					}
				}
				return filtered
			},
			wantIssues: []string{"ledger missing setup item setup/pipeline_dataset_builds"},
		},
		{
			name: "duplicate setup row",
			mutate: func(records [][]string) [][]string {
				for _, record := range records {
					if record[0] == "setup" && record[1] == "native_fixture_start" {
						return append(records, append([]string(nil), record...))
					}
				}
				t.Fatal("setup fixture row not found")
				return nil
			},
			wantIssues: []string{"duplicates line"},
		},
		{
			name: "unexpected replacement setup row",
			mutate: func(records [][]string) [][]string {
				for _, record := range records {
					if record[0] == "setup" && record[1] == "native_fixture_start" {
						record[1] = "replacement_fixture_start"
						return records
					}
				}
				t.Fatal("setup fixture row not found")
				return nil
			},
			wantIssues: []string{
				"unexpected setup item \"setup/replacement_fixture_start\"",
				"ledger missing setup item setup/native_fixture_start",
			},
		},
		{
			name: "nonoptional setup marked not applicable",
			mutate: func(records [][]string) [][]string {
				for _, record := range records {
					if record[0] == "setup" && record[1] == "pipeline_dataset_builds" {
						record[3] = "not_applicable"
						record[6] = "attempted bypass"
						return records
					}
				}
				t.Fatal("setup fixture row not found")
				return nil
			},
			wantIssues: []string{"setup item \"setup/pipeline_dataset_builds\" cannot be not_applicable"},
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			records := test.mutate(readTemplateRecords(t, templatePath))
			summary, err := loadLedger(writeRecords(t, ledgerHeader, records))
			if err != nil {
				t.Fatal(err)
			}
			if summary.setupTotal != len(expectedSetupItems) {
				t.Fatalf("setup total=%d want=%d", summary.setupTotal, len(expectedSetupItems))
			}
			joined := strings.Join(summary.issues, "\n")
			for _, want := range test.wantIssues {
				if !strings.Contains(joined, want) {
					t.Fatalf("missing issue %q in %v", want, summary.issues)
				}
			}
		})
	}
}

func TestOnlyOptionalAIPSetupMayBeNotApplicable(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	for _, record := range records {
		if record[0] == "setup" {
			record[3] = "complete"
			record[5] = "10"
		} else {
			record[3] = "pass"
		}
		record[6] = "verified synthetic evidence"
		if record[0] == "setup" && record[1] == "aip_evaluation_if_available" {
			record[3] = "not_applicable"
			record[5] = ""
			record[6] = "AIP is unavailable in this enrollment"
		}
	}
	ledger, err := loadLedger(writeRecords(t, ledgerHeader, records))
	if err != nil {
		t.Fatal(err)
	}
	if len(ledger.issues) != 0 || ledger.setupCompleted != len(expectedSetupItems) {
		t.Fatalf("optional AIP setup was not accepted: %+v", ledger)
	}
}

func TestLedgerRejectsMisplacedActiveSeconds(t *testing.T) {
	t.Run("required gate", func(t *testing.T) {
		records := completedLedgerRecords(t)
		for _, record := range records {
			if record[0] == "safety" && record[1] == "privacy_canaries_absent" {
				record[5] = "10"
			}
		}
		ledger, err := loadLedger(writeRecords(t, ledgerHeader, records))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(ledger.issues, "\n"), "required gates must not record setup active_seconds") {
			t.Fatalf("gate active_seconds was accepted: %v", ledger.issues)
		}
	})

	t.Run("not applicable setup", func(t *testing.T) {
		records := completedLedgerRecords(t)
		for _, record := range records {
			if record[0] == "setup" && record[1] == "aip_evaluation_if_available" {
				record[3] = "not_applicable"
				record[5] = "10"
				record[6] = "AIP is unavailable in this enrollment"
			}
		}
		ledger, err := loadLedger(writeRecords(t, ledgerHeader, records))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(ledger.issues, "\n"), "not_applicable setup row must leave active_seconds empty") {
			t.Fatalf("not-applicable active_seconds was accepted: %v", ledger.issues)
		}
	})
}

func TestSetupSystemOwnershipCannotBeReassigned(t *testing.T) {
	records := completedLedgerRecords(t)
	for _, record := range records {
		if record[0] == "setup" {
			record[4] = "native"
		}
	}
	ledgerPath := writeRecords(t, ledgerHeader, records)
	ledger, err := loadLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ledger.issues, "\n")
	if !strings.Contains(joined, "setup item \"setup/pipeline_dataset_builds\" must use system foundry, not \"native\"") {
		t.Fatalf("setup ownership mutation was not rejected: %v", ledger.issues)
	}
	if ledger.setupSeconds["foundry"] != 0 || ledger.setupCompleted != 2 {
		t.Fatalf("reassigned setup burden was counted: completed=%d seconds=%v", ledger.setupCompleted, ledger.setupSeconds)
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", completedTimingFixture(t),
		"--ledger", ledgerPath,
		"--outcome", "ADOPT SELECTIVELY",
	}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "refusing ADOPT SELECTIVELY") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestRequiredGateSystemOwnershipCannotBeReassigned(t *testing.T) {
	records := completedLedgerRecords(t)
	for _, record := range records {
		if record[0] == "safety" || record[0] == "decision" {
			record[4] = "native"
		}
	}
	ledgerPath := writeRecords(t, ledgerHeader, records)
	ledger, err := loadLedger(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ledger.issues, "\n")
	if !strings.Contains(joined, "required gate \"safety/privacy_canaries_absent\" must use system shared, not \"native\"") || !strings.Contains(joined, "required gate \"decision/ai_reliability_score_4\" must use system foundry, not \"native\"") {
		t.Fatalf("required-gate ownership mutation was not rejected: %v", ledger.issues)
	}

	var stdout, stderr bytes.Buffer
	exitCode := run([]string{
		"--timings", completedTimingFixture(t),
		"--ledger", ledgerPath,
		"--outcome", "ADOPT SELECTIVELY",
	}, &stdout, &stderr)
	if exitCode != 1 || !strings.Contains(stderr.String(), "refusing ADOPT SELECTIVELY") {
		t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
	}
}

func TestCSVInputsAreBounded(t *testing.T) {
	t.Run("bytes", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "oversized.csv")
		if err := os.WriteFile(path, bytes.Repeat([]byte("x"), int(maximumCSVBytes)+1), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, err := readCSV(path, timingHeader); err == nil || !strings.Contains(err.Error(), "byte limit") {
			t.Fatalf("oversized CSV error=%v", err)
		}
	})

	t.Run("rows", func(t *testing.T) {
		records := make([][]string, maximumCSVRows+1)
		for index := range records {
			records[index] = make([]string, len(timingHeader))
		}
		if _, err := readCSV(writeRecords(t, timingHeader, records), timingHeader); err == nil || !strings.Contains(err.Error(), "row limit") {
			t.Fatalf("over-row CSV error=%v", err)
		}
	})

	t.Run("field", func(t *testing.T) {
		record := make([]string, len(timingHeader))
		record[0] = strings.Repeat("x", maximumCSVFieldBytes+1)
		if _, err := readCSV(writeRecords(t, timingHeader, [][]string{record}), timingHeader); err == nil || !strings.Contains(err.Error(), "field limit") {
			t.Fatalf("over-field CSV error=%v", err)
		}
	})

	t.Run("unexpected header is not echoed", func(t *testing.T) {
		const sentinel = "sensitive-wrong-file-header"
		path := writeRecords(t, []string{sentinel}, nil)
		_, err := readCSV(path, timingHeader)
		if err == nil || !strings.Contains(err.Error(), "unexpected CSV header") || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("unexpected-header error=%v", err)
		}
	})

	t.Run("oversized header is bounded before comparison", func(t *testing.T) {
		const sentinel = "sensitive-oversized-header"
		path := writeRecords(t, []string{sentinel + strings.Repeat("x", maximumCSVFieldBytes)}, nil)
		_, err := readCSV(path, timingHeader)
		if err == nil || !strings.Contains(err.Error(), "header field 1") || strings.Contains(err.Error(), sentinel) {
			t.Fatalf("oversized-header error=%v", err)
		}
	})
}

func TestLedgerDiagnosticsEscapeRecordControlledValues(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	records[0][1] = "unexpected\x1b[31mitem"
	ledger, err := loadLedger(writeRecords(t, ledgerHeader, records))
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(ledger.issues, "\n")
	if strings.Contains(joined, "\x1b") || !strings.Contains(joined, `\x1b`) {
		t.Fatalf("ledger diagnostic did not escape terminal control: %q", joined)
	}
}

func TestRequiredEvidenceAndNarrativeFieldsMustBeVisible(t *testing.T) {
	tests := []struct {
		name      string
		invisible string
	}{
		{name: "zero width format", invisible: "\u200b"},
		{name: "embedded NUL", invisible: "verified\x00evidence"},
		{name: "braille pattern blank", invisible: "\u2800"},
		{name: "hangul filler", invisible: "\u3164"},
		{name: "punctuation only", invisible: "."},
		{name: "emoji only", invisible: "⚠"},
		{name: "non-ASCII letter only", invisible: "é"},
	}
	for _, test := range tests {
		t.Run(test.name+" ledger", func(t *testing.T) {
			records := completedLedgerRecords(t)
			for _, record := range records {
				record[6] = test.invisible
			}
			var stdout, stderr bytes.Buffer
			exitCode := run([]string{
				"--timings", completedTimingFixture(t),
				"--ledger", writeRecords(t, ledgerHeader, records),
				"--outcome", "ADOPT SELECTIVELY",
			}, &stdout, &stderr)
			if exitCode != 1 || !strings.Contains(stdout.String(), "lacks evidence") {
				t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
			}
		})

		t.Run(test.name+" timing", func(t *testing.T) {
			records := completedTimingRecords(t)
			for _, record := range records {
				record[12] = test.invisible
			}
			var stdout, stderr bytes.Buffer
			exitCode := run([]string{
				"--timings", writeRecords(t, timingHeader, records),
				"--ledger", completedLedgerFixture(t),
				"--outcome", "ADOPT SELECTIVELY",
			}, &stdout, &stderr)
			if exitCode != 1 || !strings.Contains(stdout.String(), "missing answer") {
				t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
			}
		})
	}
}

func TestActiveSecondsRejectsExtremeFiniteValues(t *testing.T) {
	t.Run("setup aggregation", func(t *testing.T) {
		records := completedLedgerRecords(t)
		for _, record := range records {
			if record[0] == "setup" {
				record[5] = "1e308"
			}
		}
		var stdout, stderr bytes.Buffer
		exitCode := run([]string{
			"--timings", completedTimingFixture(t),
			"--ledger", writeRecords(t, ledgerHeader, records),
			"--outcome", "ADOPT SELECTIVELY",
		}, &stdout, &stderr)
		if exitCode != 1 || !strings.Contains(stdout.String(), "between 0.01 and 86400 seconds") {
			t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
		}
	})

	t.Run("timing medians", func(t *testing.T) {
		records := completedTimingRecords(t)
		for _, record := range records {
			if record[6] == "native" {
				record[8] = "1e308"
			} else {
				record[8] = "6e307"
			}
		}
		var stdout, stderr bytes.Buffer
		exitCode := run([]string{
			"--timings", writeRecords(t, timingHeader, records),
			"--ledger", completedLedgerFixture(t),
			"--outcome", "ADOPT SELECTIVELY",
		}, &stdout, &stderr)
		if exitCode != 1 || !strings.Contains(stdout.String(), "between 0.01 and 86400 seconds") {
			t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
		}
	})

	t.Run("subnormal values", func(t *testing.T) {
		timingRecords := completedTimingRecords(t)
		for _, record := range timingRecords {
			if record[6] == "native" {
				record[8] = "1"
			} else {
				record[8] = "5e-324"
			}
		}
		ledgerRecords := completedLedgerRecords(t)
		for _, record := range ledgerRecords {
			if record[0] == "setup" {
				record[5] = "5e-324"
			}
		}
		var stdout, stderr bytes.Buffer
		exitCode := run([]string{
			"--timings", writeRecords(t, timingHeader, timingRecords),
			"--ledger", writeRecords(t, ledgerHeader, ledgerRecords),
			"--outcome", "ADOPT SELECTIVELY",
		}, &stdout, &stderr)
		if exitCode != 1 || !strings.Contains(stdout.String(), "between 0.01 and 86400 seconds") {
			t.Fatalf("exit=%d stdout=%s stderr=%s", exitCode, stdout.String(), stderr.String())
		}
	})
}

func TestNoSetupRowsCannotPassEligibility(t *testing.T) {
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	filtered := records[:0]
	for _, record := range records {
		if record[0] == "setup" {
			continue
		}
		record[3] = "pass"
		record[6] = "verified synthetic evidence"
		filtered = append(filtered, record)
	}
	ledgerPath := writeRecords(t, ledgerHeader, filtered)
	report, err := evaluateFiles(completedTimingFixture(t), ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if report.eligible {
		t.Fatal("ledger without setup rows was eligible")
	}
	if report.ledger.setupTotal != len(expectedSetupItems) || report.ledger.setupCompleted != 0 {
		t.Fatalf("setup summary=%d/%d", report.ledger.setupCompleted, report.ledger.setupTotal)
	}
	joined := strings.Join(report.reasons, "\n")
	if !strings.Contains(joined, "safety/setup ledger has validation errors") || !strings.Contains(joined, "setup/maintenance ledger is incomplete (0/9") {
		t.Fatalf("eligibility reasons=%v", report.reasons)
	}
}

func completedTimingFixture(t *testing.T) string {
	t.Helper()
	return writeRecords(t, timingHeader, completedTimingRecords(t))
}

func completedTimingRecords(t *testing.T) [][]string {
	t.Helper()
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "timing-template.csv"))
	for _, record := range records {
		round := record[0]
		record[1] = "clean-session-" + round
		record[2] = "2026-09-0" + round + "T12:00:00Z"
		if record[6] == "native" {
			record[8] = "100"
		} else {
			record[8] = "60"
		}
		record[9] = "2"
		record[10] = "0"
		record[11] = "0"
		record[12] = "Ground-truth answer"
		record[13] = "object:fixture"
		record[14] = "none"
		record[15] = "Completeness and ambiguity preserved"
		record[16] = "No actor, causality, or mutation established"
		record[17] = "pass"
	}
	return records
}

func completedLedgerFixture(t *testing.T) string {
	t.Helper()
	return writeRecords(t, ledgerHeader, completedLedgerRecords(t))
}

func completedLedgerRecords(t *testing.T) [][]string {
	t.Helper()
	records := readTemplateRecords(t, filepath.Join("..", "..", "evaluation", "safety-setup-ledger-template.csv"))
	for _, record := range records {
		if record[0] == "setup" {
			record[3] = "complete"
			record[5] = "10"
		} else {
			record[3] = "pass"
		}
		record[6] = "verified synthetic evidence"
	}
	return records
}

func readTemplateRecords(t *testing.T, path string) [][]string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	reader := csv.NewReader(file)
	records, err := reader.ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	return records[1:]
}

func writeRecords(t *testing.T, header []string, records [][]string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "fixture.csv")
	file, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	writer := csv.NewWriter(file)
	if err := writer.Write(header); err != nil {
		t.Fatal(err)
	}
	if err := writer.WriteAll(records); err != nil {
		t.Fatal(err)
	}
	writer.Flush()
	if err := writer.Error(); err != nil {
		t.Fatal(err)
	}
	if err := file.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}
