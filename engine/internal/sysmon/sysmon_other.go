//go:build !windows

package sysmon

func sampleCPUPercent() float64 {
	return 0
}

func sampleMemory() (float64, uint64, uint64) {
	return 0, 0, 0
}

func readThermalCelsius() (float64, bool, string) {
	return 0, false, "Bu platformda sıcaklık sensörü desteklenmiyor"
}
