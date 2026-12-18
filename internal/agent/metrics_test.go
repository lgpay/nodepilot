package agent

import "testing"

func TestParseProcStatCPU(t *testing.T) {
	sample := `cpu  1000 50 250 8000 200 10 20 0 0 0
cpu0 500 25 125 4000 100 5 10 0 0 0
`
	idle, total, ok := parseProcStatCPU(sample)
	if !ok {
		t.Fatalf("expected parseProcStatCPU to succeed")
	}
	if idle != 8200 {
		t.Fatalf("expected idle=8200 (idle+iowait), got %d", idle)
	}
	if total != 9530 {
		t.Fatalf("expected total=9530, got %d", total)
	}

	pct := calcCPUPercent(8200, 9530, 8900, 10530) // totalDelta=1000, idleDelta=700 => 30.0%
	if pct != 30.0 {
		t.Fatalf("expected 30.0%% CPU, got %.1f%%", pct)
	}

	if _, _, ok := parseProcStatCPU("invalid"); ok {
		t.Fatalf("expected invalid /proc/stat to fail")
	}
}

func TestParseProcMeminfo(t *testing.T) {
	modern := `MemTotal:       4000000 kB
MemFree:         500000 kB
MemAvailable:   1000000 kB
Buffers:         100000 kB
Cached:          400000 kB
`
	pct, ok := parseProcMeminfo(modern)
	if !ok {
		t.Fatalf("expected parseProcMeminfo to succeed")
	}
	if pct != 75.0 {
		t.Fatalf("expected 75.0%% mem usage, got %.1f%%", pct)
	}

	legacy := `MemTotal:       2000000 kB
MemFree:         500000 kB
Buffers:         250000 kB
Cached:          250000 kB
`
	pct, ok = parseProcMeminfo(legacy)
	if !ok {
		t.Fatalf("expected legacy parseProcMeminfo to succeed")
	}
	if pct != 50.0 {
		t.Fatalf("expected 50.0%% legacy mem usage, got %.1f%%", pct)
	}

	if _, ok := parseProcMeminfo(""); ok {
		t.Fatalf("expected empty meminfo to fail")
	}
}
