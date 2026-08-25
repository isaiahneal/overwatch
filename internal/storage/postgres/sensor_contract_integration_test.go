package postgres

import "testing"

func TestV12SensorIdentityQueriesAreBounded(t *testing.T) {
	store, ctx := openIsolatedIntegrationStore(t)
	if err := Migrate(ctx, store.Pool()); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Pool().Exec(ctx, `INSERT INTO sensors(id,name)
		SELECT 'sensor-list-'||lpad(value::text,3,'0'), 'Sensor '||value::text
		FROM generate_series(1,201) value`); err != nil {
		t.Fatal(err)
	}
	exists, err := store.SensorExists(ctx, "sensor-list-201")
	if err != nil || !exists {
		t.Fatalf("existing sensor: exists=%t err=%v", exists, err)
	}
	exists, err = store.SensorExists(ctx, "sensor-list-unknown")
	if err != nil || exists {
		t.Fatalf("unknown sensor: exists=%t err=%v", exists, err)
	}
	sensors, err := store.ListSensors(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(sensors) != 200 {
		t.Fatalf("listed sensors=%d want=200", len(sensors))
	}
}
