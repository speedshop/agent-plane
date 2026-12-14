package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"strings"
)

const maxEvent = 1 << 20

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
		refuse(w, 502)
		return
	}
	defer response.Body.Close()
	if response.StatusCode != 200 || strings.TrimSpace(strings.SplitN(response.Header.Get("Content-Type"), ";", 2)[0]) != "text/event-stream" {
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
		_, err := w.Write(frame)
		return err == nil && controller.Flush() == nil
	}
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
