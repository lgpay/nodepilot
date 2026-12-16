package agent

import (
	"fmt"
	"log"
	"os/exec"
	"sync"
	"time"
)

var (
	cmd           *exec.Cmd
	cmdDone       chan struct{}
	xraySuspended bool
	mu            sync.Mutex
	opMu          sync.Mutex // 串行化 Restart / Stop / Suspend，避免并发启停交错
	xrayBin       = "/usr/local/bin/xray"
	configPath    string
)

// SetXrayBin 设置 xray 二进制路径
func SetXrayBin(p string) {
	if p != "" {
		mu.Lock()
		xrayBin = p
		mu.Unlock()
	}
}

// SetConfigPath 设置配置文件路径（用于状态展示）
func SetConfigPath(p string) {
	mu.Lock()
	configPath = p
	mu.Unlock()
}

// GetConfigPath 并发安全地读取当前 xray 配置文件路径
func GetConfigPath() string {
	mu.Lock()
	defer mu.Unlock()
	return configPath
}

func getXrayBin() string {
	mu.Lock()
	defer mu.Unlock()
	return xrayBin
}

// Validate 用 `xray run -test` 校验配置是否合法（不启动进程）。
// xray 二进制缺失时跳过校验（与 Restart 的优雅降级一致）。
func Validate(path string) error {
	bin := getXrayBin()
	if _, err := exec.LookPath(bin); err != nil {
		return nil
	}
	c := exec.Command(bin, "run", "-test", "-config", path)
	out, err := c.CombinedOutput()
	if err != nil {
		return fmt.Errorf("xray 配置校验失败: %v\n%s", err, string(out))
	}
	return nil
}

// stopProcess 终止进程并等待唯一 reaper goroutine 完成 Wait，避免对同一进程重复 Wait。
func stopProcess(c *exec.Cmd, done chan struct{}) {
	if c == nil || c.Process == nil {
		return
	}
	_ = c.Process.Kill()
	if done != nil {
		select {
		case <-done:
		case <-time.After(5 * time.Second):
		}
	}
}

// Stop 停止当前运行的 xray 进程（优雅退出时调用，避免遗留孤儿进程）。
func Stop() {
	opMu.Lock()
	defer opMu.Unlock()
	mu.Lock()
	oldCmd := cmd
	oldDone := cmdDone
	cmd = nil
	cmdDone = nil
	mu.Unlock()
	stopProcess(oldCmd, oldDone)
}

// Suspend 挂起并停止 xray（节点被控制面禁用或到期时调用，防止看护循环反复拉起）。
func Suspend() {
	opMu.Lock()
	defer opMu.Unlock()
	mu.Lock()
	xraySuspended = true
	oldCmd := cmd
	oldDone := cmdDone
	cmd = nil
	cmdDone = nil
	mu.Unlock()
	stopProcess(oldCmd, oldDone)
}

// Resume 解除挂起状态（控制面重新启用节点后由心跳恢复）。
func Resume() {
	mu.Lock()
	xraySuspended = false
	mu.Unlock()
}

// Restart 重启 xray：kill 旧进程后启动新进程（MVP 用重启实现 reload）
func Restart(path string) error {
	opMu.Lock()
	defer opMu.Unlock()

	mu.Lock()
	oldCmd := cmd
	oldDone := cmdDone
	cmd = nil
	cmdDone = nil
	xraySuspended = false
	bin := xrayBin
	mu.Unlock()

	stopProcess(oldCmd, oldDone)

	if _, err := exec.LookPath(bin); err != nil {
		log.Printf("[agent] xray binary not found at %s, skip start (config written to %s)", bin, path)
		mu.Lock()
		configPath = path
		mu.Unlock()
		// 优雅降级：配置已落盘，MVP 演示下发生成；真实部署需预置 xray
		return nil
	}
	c := exec.Command(bin, "run", "-c", path)
	c.Stdout = log.Writer()
	c.Stderr = log.Writer()
	if err := c.Start(); err != nil {
		return err
	}
	done := make(chan struct{})
	mu.Lock()
	cmd = c
	cmdDone = done
	configPath = path
	mu.Unlock()
	log.Printf("[agent] xray started (pid=%d)", c.Process.Pid)
	// 唯一 reaper goroutine：进程退出时清空 cmd 并关闭 done，保证 IsXrayRunning 准确且不重复 Wait
	go func(pc *exec.Cmd, ch chan struct{}) {
		_ = pc.Wait()
		mu.Lock()
		if cmd == pc { // 仅当仍指向当前 xray 进程时清空，避免误清重启后的新进程
			cmd = nil
			cmdDone = nil
			log.Printf("[agent] xray process exited (pid=%d)", pc.Process.Pid)
		}
		mu.Unlock()
		close(ch)
	}(c, done)
	return nil
}

// IsXrayRunning 返回 xray 进程是否在运行
func IsXrayRunning() bool {
	mu.Lock()
	defer mu.Unlock()
	return cmd != nil && cmd.Process != nil
}

// EnsureXrayRunning 看护：已有落盘配置但 xray 进程不在运行时自动拉起（崩溃自愈）。
// 若节点处于挂起状态（被控制面禁用/到期），不拉起。由心跳循环周期调用。
func EnsureXrayRunning() {
	mu.Lock()
	p := configPath
	suspended := xraySuspended
	running := cmd != nil && cmd.Process != nil
	mu.Unlock()
	if suspended || p == "" || running {
		return
	}
	log.Printf("[agent] xray not running, auto-restart with %s", p)
	if err := Restart(p); err != nil {
		log.Printf("[agent] xray auto-restart failed: %v", err)
	}
}
