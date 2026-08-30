package rdp

import (
	"fmt"
	"strings"
)

type screenInfo struct {
	Width  int
	Height int
	Scale  float64
}

// probeScreen is replaced in tests. Width/Height must be points (logical), not pixels.
var probeScreen = platformScreen

func sessionSizeArgs() []string {
	s := probeScreen()
	if s.Width >= 1024 && s.Height >= 640 {
		return []string{fmt.Sprintf("/size:%dx%d", s.Width, s.Height)}
	}
	// /size:100% is device pixels on Retina — Windows then renders a 3k desktop at 100% DPI.
	if s.Scale >= 1.5 {
		return []string{"/size:100%", "/scale:180", "/scale-desktop:200"}
	}
	return []string{"/size:100%"}
}

func parseScreenProbe(s string) (screenInfo, bool) {
	var w, h int
	var scale float64
	_, err := fmt.Sscanf(strings.TrimSpace(s), "w=%d h=%d scale=%f", &w, &h, &scale)
	if err != nil || w < 1 || h < 1 {
		return screenInfo{}, false
	}
	if scale < 1 {
		scale = 1
	}
	return screenInfo{Width: w, Height: h, Scale: scale}, true
}
