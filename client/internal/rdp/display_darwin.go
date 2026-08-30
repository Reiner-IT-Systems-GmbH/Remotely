//go:build darwin

package rdp

import "os/exec"

func platformScreen() screenInfo {
	out, err := exec.Command("osascript", "-l", "JavaScript", "-e",
		`ObjC.import("AppKit"); var s=$.NSScreen.mainScreen; var f=s.visibleFrame; "w="+Math.round(f.size.width)+" h="+Math.round(f.size.height)+" scale="+s.backingScaleFactor`,
	).Output()
	if err != nil {
		return screenInfo{Scale: 2}
	}
	info, ok := parseScreenProbe(string(out))
	if !ok {
		return screenInfo{Scale: 2}
	}
	return info
}
