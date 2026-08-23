ALTER TABLE scan_runs DROP CONSTRAINT scan_runs_status_check;
ALTER TABLE scan_runs ADD CONSTRAINT scan_runs_status_check
    CHECK (status IN ('queued', 'running', 'completed', 'partial', 'failed', 'cancelled'));

UPDATE scan_runs SET status='partial'
WHERE status='completed' AND jsonb_array_length(errors)>0;
