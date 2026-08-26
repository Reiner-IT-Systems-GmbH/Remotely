package term

import (
	"encoding/json"
	"io"
	"net/http"
	"strings"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 4096,
	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

type resizeMsg struct {
	Type string `json:"type"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request, id string) {
	s := h.Get(id)
	if s == nil {
		http.Error(w, "session not found", http.StatusNotFound)
		return
	}
	if s.Kind != "ssh" || s.stdout == nil {
		http.Error(w, "not a terminal session", http.StatusBadRequest)
		return
	}
	conn, err := upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	defer conn.Close()

	go func() {
		buf := make([]byte, 4096)
		for {
			n, err := s.stdout.Read(buf)
			if n > 0 {
				if werr := conn.WriteMessage(websocket.BinaryMessage, buf[:n]); werr != nil {
					return
				}
			}
			if err != nil {
				_ = conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(websocket.CloseNormalClosure, ""))
				return
			}
		}
	}()

	for {
		mt, data, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if mt == websocket.TextMessage && len(data) > 0 && data[0] == '{' {
			var msg resizeMsg
			if json.Unmarshal(data, &msg) == nil && strings.EqualFold(msg.Type, "resize") {
				_ = s.Resize(msg.Cols, msg.Rows)
				continue
			}
		}
		if _, err := s.Write(data); err != nil {
			if err == io.ErrClosedPipe {
				return
			}
		}
	}
}
