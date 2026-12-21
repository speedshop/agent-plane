package model

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/speedshop/agent-plane/gateways/model/routing"
)

const (
	maxEvent           = 1 << 20
	streamIdleTimeout  = 300 * time.Second
	streamWriteTimeout = 60 * time.Second
)

type streamEvent struct {
	name  string
	data  bytes.Buffer
	size  int
	lines int
	ping  bool
}

func (e *streamEvent) add(line []byte) bool {
	e.size += len(line)
	if e.size > maxEvent {
		return false
	}
	field, value, _ := bytes.Cut(bytes.TrimRight(line, "\r\n"), []byte(":"))
	value = bytes.TrimPrefix(value, []byte(" "))
	switch string(field) {
	case "":
		e.ping = true
	case "event":
		e.name = string(value)
	case "data":
		if e.lines != 0 {
			e.data.WriteByte('\n')
		}
		e.lines++
		e.data.Write(value)
	}
	return true
}

func (e *streamEvent) frame(p protocol) (frame []byte, terminal, content bool) {
	data := bytes.TrimSpace(e.data.Bytes())
	if p.route == "chat/completions" && (e.name == "" || e.name == "message") && bytes.Equal(data, []byte("[DONE]")) {
		return []byte("data: [DONE]\n\n"), true, false
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(data, &fields) != nil || fields == nil || (fields["error"] != nil && !bytes.Equal(bytes.TrimSpace(fields["error"]), []byte("null"))) {
		return nil, false, false
	}
	var out bytes.Buffer
	switch p.route {
	case "messages":
		var kind string
		if json.Unmarshal(fields["type"], &kind) != nil || e.name != kind {
			return nil, false, false
		}
		switch kind {
		case "message_stop":
			terminal = true
		case "ping", "message_start", "message_delta", "content_block_start", "content_block_delta", "content_block_stop":
		default:
			return nil, false, false
		}
		out.WriteString("event: " + kind + "\n")
	case "responses":
		var kind string
		if json.Unmarshal(fields["type"], &kind) != nil || kind == "" || (e.name != "" && e.name != kind) {
			return nil, false, false
		}
		if kind == "error" || kind == "response.failed" || !strings.HasPrefix(kind, "response.") {
			return nil, false, false
		}
		if kind == "response.completed" || kind == "response.incomplete" {
			terminal = true
		}
		out.WriteString("event: " + kind + "\n")
	default:
		if (e.name != "" && e.name != "message") || !bytes.Equal(fields["object"], []byte(`"chat.completion.chunk"`)) || !bytes.HasPrefix(fields["choices"], []byte("[")) {
			return nil, false, false
		}
	}
	out.WriteString("data: ")
	if json.Compact(&out, data) != nil {
		return nil, false, false
	}
	out.WriteString("\n\n")
	return out.Bytes(), terminal, !terminal && e.name != "ping"
}

func stream(w http.ResponseWriter, response *http.Response, err error, p protocol, confirmCompletion func() bool) {
	if err != nil {
		log.Printf("stream upstream error route=%s err=%v", p.route, err)
		refuse(w, 502)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || strings.TrimSpace(strings.SplitN(response.Header.Get("Content-Type"), ";", 2)[0]) != "text/event-stream" {
		if routing.IsRouteAuthExpired(response) {
			log.Printf("stream route auth expired route=%s status=%d", p.route, response.StatusCode)
			routing.WriteRouteAuthExpired(w, p.route)
			return
		}
		log.Printf("stream upstream rejected route=%s status=%d content_type=%q", p.route, response.StatusCode, response.Header.Get("Content-Type"))
		refuse(w, 502)
		return
	}
	started := false
	controller := http.NewResponseController(w)
	write := func(frame []byte) bool {
		if !started {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-store")
			started = true
		}
		_ = controller.SetWriteDeadline(time.Now().Add(streamWriteTimeout))
		_, err := w.Write(frame)
		return err == nil && controller.Flush() == nil
	}
	idleTimer := time.AfterFunc(streamIdleTimeout, func() {
		_ = response.Body.Close()
	})
	defer idleTimer.Stop()
	reader := bufio.NewReaderSize(response.Body, maxEvent+1)
	var event streamEvent
	var terminalFrame []byte
	seenContent := false
	for total := 0; ; {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			if err == io.EOF && len(line) == 0 && event.size == 0 && terminalFrame != nil && confirmCompletion() {
				write(terminalFrame)
				return
			}
			break
		}
		idleTimer.Reset(streamIdleTimeout)
		total += len(line)
		if total > maxStream {
			break
		}
		if !bytes.Equal(line, []byte("\n")) && !bytes.Equal(line, []byte("\r\n")) {
			if !event.add(line) {
				break
			}
			continue
		}
		if event.lines == 0 && event.name == "" {
			if event.ping && terminalFrame == nil && !write([]byte(": keepalive\n\n")) {
				return
			}
			event = streamEvent{}
			continue
		}
		frame, terminal, content := event.frame(p)
		event = streamEvent{}
		if frame == nil || terminalFrame != nil || (terminal && !seenContent) {
			break
		}
		if terminal {
			terminalFrame = frame
			continue
		}
		seenContent = seenContent || content
		if !write(frame) {
			return
		}
	}
	if !started {
		refuse(w, 502)
		return
	}
	if p.route == "messages" {
		write([]byte("event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"api_error\",\"message\":\"inference stream failed\"}}\n\n"))
	} else if p.route == "responses" {
		write([]byte("event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"upstream_error\",\"message\":\"inference stream failed\"}}\n\n"))
	} else {
		write([]byte("data: {\"error\":{\"type\":\"upstream_error\",\"message\":\"inference stream failed\"}}\n\n"))
	}
}

func collectMessagesJSON(w http.ResponseWriter, response *http.Response, err error, p protocol, confirmCompletion func() bool) {
	if err != nil {
		log.Printf("stream upstream error route=%s err=%v", p.route, err)
		refuse(w, 502)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || strings.TrimSpace(strings.SplitN(response.Header.Get("Content-Type"), ";", 2)[0]) != "text/event-stream" {
		if routing.IsRouteAuthExpired(response) {
			log.Printf("stream route auth expired route=%s status=%d", p.route, response.StatusCode)
			routing.WriteRouteAuthExpired(w, p.route)
			return
		}
		log.Printf("stream upstream rejected route=%s status=%d content_type=%q", p.route, response.StatusCode, response.Header.Get("Content-Type"))
		refuse(w, 502)
		return
	}
	idleTimer := time.AfterFunc(streamIdleTimeout, func() {
		_ = response.Body.Close()
	})
	defer idleTimer.Stop()

	reader := bufio.NewReaderSize(response.Body, maxEvent+1)
	var event streamEvent
	var terminalFrame []byte
	seenContent := false
	var msg map[string]any
	var blocks []map[string]any
	partialJSON := map[int]*strings.Builder{}

	applyEvent := func(rawData []byte) {
		var ev map[string]any
		dec := json.NewDecoder(bytes.NewReader(rawData))
		dec.UseNumber()
		if dec.Decode(&ev) != nil {
			return
		}
		kind, _ := ev["type"].(string)
		switch kind {
		case "message_start":
			if m, ok := ev["message"].(map[string]any); ok {
				msg = m
				if _, ok := msg["content"]; !ok {
					msg["content"] = []any{}
				}
			}
		case "content_block_start":
			idxNum, ok := ev["index"].(json.Number)
			if !ok {
				return
			}
			idx, err := idxNum.Int64()
			if err != nil || idx < 0 || idx > 1024 {
				return
			}
			for len(blocks) <= int(idx) {
				blocks = append(blocks, nil)
			}
			if cb, ok := ev["content_block"].(map[string]any); ok {
				blocks[int(idx)] = cb
			}
		case "content_block_delta":
			idxNum, ok := ev["index"].(json.Number)
			if !ok {
				return
			}
			idx, err := idxNum.Int64()
			if err != nil || idx < 0 || int(idx) >= len(blocks) || blocks[int(idx)] == nil {
				return
			}
			delta, _ := ev["delta"].(map[string]any)
			deltaType, _ := delta["type"].(string)
			block := blocks[int(idx)]
			switch deltaType {
			case "text_delta":
				if t, ok := delta["text"].(string); ok {
					prev, _ := block["text"].(string)
					block["text"] = prev + t
				}
			case "thinking_delta":
				if t, ok := delta["thinking"].(string); ok {
					prev, _ := block["thinking"].(string)
					block["thinking"] = prev + t
				}
			case "input_json_delta":
				if part, ok := delta["partial_json"].(string); ok {
					buf, exists := partialJSON[int(idx)]
					if !exists {
						buf = &strings.Builder{}
						partialJSON[int(idx)] = buf
					}
					buf.WriteString(part)
				}
			}
		case "content_block_stop":
			idxNum, ok := ev["index"].(json.Number)
			if !ok {
				return
			}
			idx, err := idxNum.Int64()
			if err != nil || idx < 0 || int(idx) >= len(blocks) || blocks[int(idx)] == nil {
				return
			}
			if buf, exists := partialJSON[int(idx)]; exists {
				var parsed any
				if json.Unmarshal([]byte(buf.String()), &parsed) == nil {
					blocks[int(idx)]["input"] = parsed
				}
				delete(partialJSON, int(idx))
			}
		case "message_delta":
			if msg == nil {
				return
			}
			if delta, ok := ev["delta"].(map[string]any); ok {
				if sr, ok := delta["stop_reason"]; ok {
					msg["stop_reason"] = sr
				}
				if ss, ok := delta["stop_sequence"]; ok {
					msg["stop_sequence"] = ss
				}
			}
			if deltaUsage, ok := ev["usage"].(map[string]any); ok {
				usage, _ := msg["usage"].(map[string]any)
				if usage == nil {
					usage = map[string]any{}
					msg["usage"] = usage
				}
				for k, v := range deltaUsage {
					usage[k] = v
				}
			}
		}
	}

	for total := 0; ; {
		line, err := reader.ReadSlice('\n')
		if err != nil {
			if err == io.EOF && len(line) == 0 && event.size == 0 && terminalFrame != nil && confirmCompletion() && msg != nil {
				content := make([]any, 0, len(blocks))
				for _, b := range blocks {
					if b != nil {
						content = append(content, b)
					}
				}
				msg["content"] = content
				out, marshalErr := json.Marshal(msg)
				if marshalErr != nil {
					refuse(w, 502)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				w.Header().Set("Cache-Control", "no-store")
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write(out)
				return
			}
			break
		}
		idleTimer.Reset(streamIdleTimeout)
		total += len(line)
		if total > maxStream {
			break
		}
		if !bytes.Equal(line, []byte("\n")) && !bytes.Equal(line, []byte("\r\n")) {
			if !event.add(line) {
				break
			}
			continue
		}
		if event.lines == 0 && event.name == "" {
			event = streamEvent{}
			continue
		}
		rawData := append([]byte(nil), bytes.TrimSpace(event.data.Bytes())...)
		frame, terminal, content := event.frame(p)
		event = streamEvent{}
		if frame == nil || terminalFrame != nil || (terminal && !seenContent) {
			break
		}
		if terminal {
			terminalFrame = frame
			continue
		}
		seenContent = seenContent || content
		applyEvent(rawData)
	}
	refuse(w, 502)
}
