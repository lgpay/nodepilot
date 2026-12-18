package agent

import (
	"bufio"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	metricsMu    sync.Mutex
	prevCPUIdle  uint64
	prevCPUTotal uint64
	hasPrevCPU   bool
)

// CollectSystemMetrics 采集本机 CPU 与内存使用率（百分比 0.0~100.0，保留 1 位小数）。
// 仅依赖 Linux /proc 文件系统（无 CGO、无外部依赖）；非 Linux 环境或读取失败时返回 0.0。
func CollectSystemMetrics() (cpuPct, memPct float64) {
	return collectCPUUsage(), collectMemUsage()
}

func collectCPUUsage() float64 {
	b, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0.0
	}
	idle, total, ok := parseProcStatCPU(string(b))
	if !ok {
		return 0.0
	}

	metricsMu.Lock()
	defer metricsMu.Unlock()

	if !hasPrevCPU {
		// 首次采样：等待 150ms 取一次短窗口差值，避免首次心跳上报 0.0。
		time.Sleep(150 * time.Millisecond)
		b2, err2 := os.ReadFile("/proc/stat")
		if err2 != nil {
			prevCPUIdle, prevCPUTotal, hasPrevCPU = idle, total, true
			return 0.0
		}
		idle2, total2, ok2 := parseProcStatCPU(string(b2))
		if !ok2 {
			prevCPUIdle, prevCPUTotal, hasPrevCPU = idle, total, true
			return 0.0
		}
		prevCPUIdle, prevCPUTotal, hasPrevCPU = idle2, total2, true
		return calcCPUPercent(idle, total, idle2, total2)
	}

	pct := calcCPUPercent(prevCPUIdle, prevCPUTotal, idle, total)
	prevCPUIdle, prevCPUTotal = idle, total
	return pct
}

func calcCPUPercent(idle1, total1, idle2, total2 uint64) float64 {
	if total2 <= total1 {
		return 0.0
	}
	totalDelta := float64(total2 - total1)
	var idleDelta float64
	if idle2 > idle1 {
		idleDelta = float64(idle2 - idle1)
	}
	usage := (1.0 - idleDelta/totalDelta) * 100.0
	if usage < 0 {
		usage = 0
	}
	if usage > 100 {
		usage = 100
	}
	return math.Round(usage*10) / 10
}

// parseProcStatCPU 解析 /proc/stat 首行 "cpu ..."，返回 (idle+iowait, total, ok)。
func parseProcStatCPU(content string) (idle, total uint64, ok bool) {
	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		var vals []uint64
		for _, f := range fields[1:] {
			v, err := strconv.ParseUint(f, 10, 64)
			if err != nil {
				return 0, 0, false
			}
			vals = append(vals, v)
			total += v
		}
		// fields[1..]: user(0), nice(1), system(2), idle(3), iowait(4), ...
		idle = vals[3]
		if len(vals) > 4 {
			idle += vals[4]
		}
		return idle, total, total > 0
	}
	return 0, 0, false
}

func collectMemUsage() float64 {
	b, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0.0
	}
	pct, ok := parseProcMeminfo(string(b))
	if !ok {
		return 0.0
	}
	return pct
}

// parseProcMeminfo 解析 /proc/meminfo，优先使用 MemAvailable，缺省回退 MemFree+Buffers+Cached。
func parseProcMeminfo(content string) (float64, bool) {
	var total, avail, free, buffers, cached uint64
	var hasAvail bool

	scanner := bufio.NewScanner(strings.NewReader(content))
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		v, err := strconv.ParseUint(fields[1], 10, 64)
		if err != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			total = v
		case "MemAvailable:":
			avail = v
			hasAvail = true
		case "MemFree:":
			free = v
		case "Buffers:":
			buffers = v
		case "Cached:":
			cached = v
		}
	}
	if total == 0 {
		return 0.0, false
	}
	if !hasAvail {
		avail = free + buffers + cached
	}
	if avail > total {
		avail = total
	}
	usedPct := float64(total-avail) / float64(total) * 100.0
	return math.Round(usedPct*10) / 10, true
}
