//go:build !darwin

package rdp

func platformScreen() screenInfo {
	return screenInfo{Scale: 1}
}
