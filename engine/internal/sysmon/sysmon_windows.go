//go:build windows

package sysmon

import (
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	kernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procGetSystemTimes       = kernel32.NewProc("GetSystemTimes")
	procGlobalMemoryStatusEx = kernel32.NewProc("GlobalMemoryStatusEx")

	cpuMu      sync.Mutex
	prevIdle   uint64
	prevKernel uint64
	prevUser   uint64
	hasPrevCPU bool
)

type filetime struct {
	LowDateTime  uint32
	HighDateTime uint32
}

func ftToUint64(ft filetime) uint64 {
	return (uint64(ft.HighDateTime) << 32) | uint64(ft.LowDateTime)
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

func readTimes() (idle, kernel, user uint64, ok bool) {
	var idleFT, kernelFT, userFT filetime
	r1, _, _ := procGetSystemTimes.Call(
		uintptr(unsafe.Pointer(&idleFT)),
		uintptr(unsafe.Pointer(&kernelFT)),
		uintptr(unsafe.Pointer(&userFT)),
	)
	if r1 == 0 {
		return 0, 0, 0, false
	}
	return ftToUint64(idleFT), ftToUint64(kernelFT), ftToUint64(userFT), true
}

func sampleCPUPercent() float64 {
	cpuMu.Lock()
	defer cpuMu.Unlock()

	if !hasPrevCPU {
		i1, k1, u1, ok := readTimes()
		if !ok {
			return 0
		}
		prevIdle, prevKernel, prevUser = i1, k1, u1
		hasPrevCPU = true
		time.Sleep(120 * time.Millisecond)
	}

	i2, k2, u2, ok := readTimes()
	if !ok {
		return 0
	}

	idleDelta := i2 - prevIdle
	kernelDelta := k2 - prevKernel
	userDelta := u2 - prevUser
	prevIdle, prevKernel, prevUser = i2, k2, u2

	total := kernelDelta + userDelta
	if total == 0 {
		return 0
	}
	busy := total - idleDelta
	pct := (float64(busy) * 100.0) / float64(total)
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return pct
}

func sampleMemory() (usedPercent float64, usedMB uint64, totalMB uint64) {
	var st memoryStatusEx
	st.Length = uint32(unsafe.Sizeof(st))
	r1, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&st)))
	if r1 == 0 || st.TotalPhys == 0 {
		return 0, 0, 0
	}
	usedBytes := st.TotalPhys - st.AvailPhys
	totalMB = st.TotalPhys / (1024 * 1024)
	usedMB = usedBytes / (1024 * 1024)
	usedPercent = (float64(usedBytes) * 100.0) / float64(st.TotalPhys)
	return usedPercent, usedMB, totalMB
}

// readThermalCelsius safely reads Windows thermal zone counter if exposed by ACPI without admin elevation.
func readThermalCelsius() (float64, bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	cmd := exec.CommandContext(
		ctx,
		"powershell",
		"-NoProfile",
		"-NonInteractive",
		"-Command",
		"try { $t = Get-CimInstance -ClassName Win32_PerfFormattedData_Counters_ThermalZoneInformation -ErrorAction Stop | Select-Object -First 1 -ExpandProperty HighPrecisionTemperature; if ($t -and $t -gt 2000) { [math]::Round(($t / 10.0) - 273.15, 1) } else { '' } } catch { '' }",
	)
	out, err := cmd.Output()
	if err != nil {
		return 0, false, "Sensör okunamadı (ACPI/yetki kısıtı)"
	}
	raw := strings.TrimSpace(string(out))
	if raw == "" {
		return 0, false, "Sensör bu sistemde kullanıcı modunda açık değil"
	}
	raw = strings.ReplaceAll(raw, ",", ".")
	val, err := strconv.ParseFloat(raw, 64)
	if err != nil || val < 5 || val > 120 {
		return 0, false, "Geçerli sıcaklık sensörü bulunamadı"
	}
	return val, true, fmt.Sprintf("%.1f °C", val)
}
