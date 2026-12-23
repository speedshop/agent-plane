package mcp

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"
	"unicode/utf8"
)

const (
	defaultMaxInlineOutputBytes   = 24 << 10
	defaultMaxBufferedOutputBytes = 4 << 20
	defaultMaxSessionBufferBytes  = 16 << 20
	defaultMaxTotalBufferBytes    = 128 << 20
	defaultOutputTTL              = 30 * time.Minute
	defaultReadChunkBytes         = 16 << 10
	readToolOutputName            = "read_tool_output"
)

type bufferedOutput struct {
	id               string
	sessionKey       string
	text             string
	originalBytes    int
	totalLines       int
	truncatedAtCap   bool
	createdAt        time.Time
}

type outputBuffer struct {
	mu                     sync.Mutex
	maxInlineBytes         int
	maxBufferedOutputBytes int
	maxSessionBytes        int
	maxTotalBytes          int
	ttl                    time.Duration
	totalBytes             int
	byID                   map[string]*bufferedOutput
	globalOrder            []string
	sessionOrder           map[string][]string
	sessionBytes           map[string]int
}

func newOutputBuffer(maxInline, maxPerOutput, maxPerSession, maxTotal int, ttl time.Duration) *outputBuffer {
	if maxInline <= 0 {
		maxInline = defaultMaxInlineOutputBytes
	}
	if maxPerOutput <= 0 {
		maxPerOutput = defaultMaxBufferedOutputBytes
	}
	if maxPerSession <= 0 {
		maxPerSession = defaultMaxSessionBufferBytes
	}
	if maxTotal <= 0 {
		maxTotal = defaultMaxTotalBufferBytes
	}
	if ttl <= 0 {
		ttl = defaultOutputTTL
	}
	return &outputBuffer{
		maxInlineBytes:         maxInline,
		maxBufferedOutputBytes: maxPerOutput,
		maxSessionBytes:        maxPerSession,
		maxTotalBytes:          maxTotal,
		ttl:                    ttl,
		byID:                   make(map[string]*bufferedOutput),
		sessionOrder:           make(map[string][]string),
		sessionBytes:           make(map[string]int),
	}
}

func (b *outputBuffer) Store(sessionKey, text string) (string, bool) {
	originalBytes := len(text)
	totalLines := strings.Count(text, "\n") + 1
	truncatedAtCap := false
	stored := text
	if len(stored) > b.maxBufferedOutputBytes {
		stored = truncateUTF8(stored, b.maxBufferedOutputBytes)
		truncatedAtCap = true
	}

	var raw [16]byte
	_, _ = rand.Read(raw[:])
	id := "out_" + hex.EncodeToString(raw[:])

	now := time.Now()
	entry := &bufferedOutput{
		id:             id,
		sessionKey:     sessionKey,
		text:           stored,
		originalBytes:  originalBytes,
		totalLines:     totalLines,
		truncatedAtCap: truncatedAtCap,
		createdAt:      now,
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	b.evictExpiredLocked(now)

	b.byID[id] = entry
	b.globalOrder = append(b.globalOrder, id)
	b.sessionOrder[sessionKey] = append(b.sessionOrder[sessionKey], id)
	b.sessionBytes[sessionKey] += len(stored)
	b.totalBytes += len(stored)

	for b.sessionBytes[sessionKey] > b.maxSessionBytes && len(b.sessionOrder[sessionKey]) > 1 {
		b.removeLocked(b.sessionOrder[sessionKey][0])
	}
	for b.totalBytes > b.maxTotalBytes && len(b.globalOrder) > 1 {
		b.removeLocked(b.globalOrder[0])
	}

	return id, truncatedAtCap
}

type readOutputResult struct {
	OutputID       string `json:"output_id"`
	Offset         int    `json:"offset"`
	ReturnedBytes  int    `json:"returned_bytes"`
	NextOffset     int    `json:"next_offset"`
	TotalBytes     int    `json:"total_bytes"`
	TotalLines     int    `json:"total_lines"`
	EOF            bool   `json:"eof"`
	TruncatedAtCap bool   `json:"truncated_at_buffer_cap,omitempty"`
	Query          string `json:"query,omitempty"`
	MatchedLines   int    `json:"matched_lines,omitempty"`
	Chunk          string `json:"chunk"`
}

func (b *outputBuffer) Read(sessionKey, outputID string, offset, limit int, query string) (readOutputResult, bool) {
	b.mu.Lock()
	defer b.mu.Unlock()

	now := time.Now()
	b.evictExpiredLocked(now)

	entry, ok := b.byID[outputID]
	if !ok || entry.sessionKey != sessionKey {
		return readOutputResult{}, false
	}

	maxChunk := b.maxInlineBytes
	if maxChunk > defaultReadChunkBytes {
		maxChunk = defaultReadChunkBytes
	}
	if limit <= 0 || limit > maxChunk {
		limit = maxChunk
	}
	if offset < 0 {
		offset = 0
	}

	if query != "" {
		return readFilteredLines(entry, query, offset, limit), true
	}

	text := entry.text
	if offset >= len(text) {
		return readOutputResult{
			OutputID:       entry.id,
			Offset:         len(text),
			ReturnedBytes:  0,
			NextOffset:     len(text),
			TotalBytes:     len(text),
			TotalLines:     entry.totalLines,
			EOF:            true,
			TruncatedAtCap: entry.truncatedAtCap,
			Chunk:          "",
		}, true
	}

	start := alignUTF8Start(text, offset)
	end := start + limit
	if end > len(text) {
		end = len(text)
	} else {
		end = alignUTF8End(text, start, end)
	}
	chunk := text[start:end]
	return readOutputResult{
		OutputID:       entry.id,
		Offset:         start,
		ReturnedBytes:  len(chunk),
		NextOffset:     end,
		TotalBytes:     len(text),
		TotalLines:     entry.totalLines,
		EOF:            end >= len(text),
		TruncatedAtCap: entry.truncatedAtCap,
		Chunk:          chunk,
	}, true
}

func readFilteredLines(entry *bufferedOutput, query string, offset, limit int) readOutputResult {
	needle := strings.ToLower(query)
	lines := strings.Split(entry.text, "\n")
	var matched []string
	for i, line := range lines {
		if strings.Contains(strings.ToLower(line), needle) {
			matched = append(matched, fmt.Sprintf("L%d: %s", i+1, line))
		}
	}
	joined := strings.Join(matched, "\n")
	if offset >= len(joined) {
		return readOutputResult{
			OutputID:       entry.id,
			Offset:         len(joined),
			ReturnedBytes:  0,
			NextOffset:     len(joined),
			TotalBytes:     len(joined),
			TotalLines:     entry.totalLines,
			EOF:            true,
			TruncatedAtCap: entry.truncatedAtCap,
			Query:          query,
			MatchedLines:   len(matched),
			Chunk:          "",
		}
	}
	start := alignUTF8Start(joined, offset)
	end := start + limit
	if end > len(joined) {
		end = len(joined)
	} else {
		end = alignUTF8End(joined, start, end)
	}
	chunk := joined[start:end]
	return readOutputResult{
		OutputID:       entry.id,
		Offset:         start,
		ReturnedBytes:  len(chunk),
		NextOffset:     end,
		TotalBytes:     len(joined),
		TotalLines:     entry.totalLines,
		EOF:            end >= len(joined),
		TruncatedAtCap: entry.truncatedAtCap,
		Query:          query,
		MatchedLines:   len(matched),
		Chunk:          chunk,
	}
}

func (b *outputBuffer) evictExpiredLocked(now time.Time) {
	for len(b.globalOrder) > 0 {
		oldestID := b.globalOrder[0]
		entry, ok := b.byID[oldestID]
		if !ok {
			b.globalOrder = b.globalOrder[1:]
			continue
		}
		if now.Sub(entry.createdAt) <= b.ttl {
			break
		}
		b.removeLocked(oldestID)
	}
}

func (b *outputBuffer) removeLocked(id string) {
	entry, ok := b.byID[id]
	if !ok {
		return
	}
	delete(b.byID, id)
	b.totalBytes -= len(entry.text)
	b.sessionBytes[entry.sessionKey] -= len(entry.text)
	if b.sessionBytes[entry.sessionKey] <= 0 {
		delete(b.sessionBytes, entry.sessionKey)
	}
	b.globalOrder = removeString(b.globalOrder, id)
	remaining := removeString(b.sessionOrder[entry.sessionKey], id)
	if len(remaining) == 0 {
		delete(b.sessionOrder, entry.sessionKey)
	} else {
		b.sessionOrder[entry.sessionKey] = remaining
	}
}

func removeString(slice []string, target string) []string {
	for i, v := range slice {
		if v == target {
			return append(slice[:i], slice[i+1:]...)
		}
	}
	return slice
}

func (b *outputBuffer) maybeCapToolCallResponse(sessionKey string, raw []byte, isSSE bool) ([]byte, bool, error) {
	if isSSE {
		return b.maybeCapToolCallSSE(sessionKey, raw)
	}
	return b.maybeCapToolCallJSON(sessionKey, raw)
}

func (b *outputBuffer) maybeCapToolCallSSE(sessionKey string, raw []byte) ([]byte, bool, error) {
	var out bytes.Buffer
	modified := false
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	scanner.Buffer(make([]byte, 64<<10), maxToolsCallRespLen)
	for scanner.Scan() {
		line := scanner.Text()
		if strings.HasPrefix(line, "data:") {
			payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
			if strings.HasPrefix(payload, "{") {
				capped, changed, err := b.maybeCapToolCallJSON(sessionKey, []byte(payload))
				if err != nil {
					return nil, false, err
				}
				if changed {
					modified = true
					out.WriteString("data: ")
					out.Write(capped)
					out.WriteByte('\n')
					continue
				}
			}
		}
		out.WriteString(line)
		out.WriteByte('\n')
	}
	if err := scanner.Err(); err != nil {
		return nil, false, err
	}
	if !modified {
		return raw, false, nil
	}
	return out.Bytes(), true, nil
}

func (b *outputBuffer) maybeCapToolCallJSON(sessionKey string, raw []byte) ([]byte, bool, error) {
	var msg map[string]json.RawMessage
	if err := json.Unmarshal(raw, &msg); err != nil {
		return raw, false, nil
	}
	resultRaw, hasResult := msg["result"]
	if !hasResult {
		return raw, false, nil
	}
	var result map[string]json.RawMessage
	if err := json.Unmarshal(resultRaw, &result); err != nil {
		return raw, false, nil
	}
	contentRaw, hasContent := result["content"]
	if !hasContent {
		return raw, false, nil
	}
	var items []json.RawMessage
	if err := json.Unmarshal(contentRaw, &items); err != nil {
		return raw, false, nil
	}

	var textParts []string
	var nonTextItems []json.RawMessage
	totalTextBytes := 0
	for _, itemRaw := range items {
		var item struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if err := json.Unmarshal(itemRaw, &item); err == nil && item.Type == "text" {
			textParts = append(textParts, item.Text)
			totalTextBytes += len(item.Text)
		} else {
			nonTextItems = append(nonTextItems, itemRaw)
		}
	}

	if totalTextBytes <= b.maxInlineBytes {
		return raw, false, nil
	}

	fullText := strings.Join(textParts, "\n")
	totalLines := strings.Count(fullText, "\n") + 1
	outputID, truncatedAtCap := b.Store(sessionKey, fullText)

	capNote := ""
	if truncatedAtCap {
		capNote = fmt.Sprintf(" (buffered first %d bytes at gateway cap)", b.maxBufferedOutputBytes)
	}
	bannerTemplate := "\n\n[Output truncated by Agent Plane MCP gateway: showing %%d of %d bytes (%d lines)%s. output_id=%s. Use read_tool_output(output_id=%q, offset=%%d, limit=%d) to read more, or pass query=\"...\" to search.]"
	limitHint := defaultReadChunkBytes
	if b.maxInlineBytes < limitHint {
		limitHint = b.maxInlineBytes
	}
	sampleBanner := fmt.Sprintf(bannerTemplate, len(fullText), totalLines, capNote, outputID, outputID, limitHint)
	bannerOverhead := len(fmt.Sprintf(sampleBanner, len(fullText), len(fullText))) + 16

	previewBudget := b.maxInlineBytes - bannerOverhead
	if previewBudget < 0 {
		previewBudget = 0
	}
	preview := truncateUTF8(fullText, previewBudget)
	banner := fmt.Sprintf(sampleBanner, len(preview), len(preview))
	combined := preview + banner
	if len(combined) > b.maxInlineBytes {
		overflow := len(combined) - b.maxInlineBytes
		if overflow < len(preview) {
			preview = truncateUTF8(preview, len(preview)-overflow)
			banner = fmt.Sprintf(sampleBanner, len(preview), len(preview))
			combined = preview + banner
		}
	}

	textItem, err := json.Marshal(map[string]string{
		"type": "text",
		"text": combined,
	})
	if err != nil {
		return nil, false, err
	}

	newContent := make([]json.RawMessage, 0, len(nonTextItems)+1)
	newContent = append(newContent, textItem)
	newContent = append(newContent, nonTextItems...)

	encodedContent, err := json.Marshal(newContent)
	if err != nil {
		return nil, false, err
	}
	result["content"] = encodedContent
	encodedResult, err := json.Marshal(result)
	if err != nil {
		return nil, false, err
	}
	msg["result"] = encodedResult
	encodedMsg, err := json.Marshal(msg)
	if err != nil {
		return nil, false, err
	}
	return encodedMsg, true, nil
}

func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	return s[:alignUTF8End(s, 0, maxBytes)]
}

func alignUTF8Start(s string, offset int) int {
	if offset <= 0 {
		return 0
	}
	if offset >= len(s) {
		return len(s)
	}
	for offset < len(s) && !utf8.RuneStart(s[offset]) {
		offset++
	}
	return offset
}

func alignUTF8End(s string, start, end int) int {
	if end >= len(s) {
		return len(s)
	}
	for end > start && !utf8.RuneStart(s[end]) {
		end--
	}
	return end
}

func readToolOutputDefinition() map[string]any {
	return map[string]any{
		"name":        readToolOutputName,
		"description": "Read or search a buffered oversized MCP tool output from the current session using its output_id.",
		"inputSchema": map[string]any{
			"type": "object",
			"properties": map[string]any{
				"output_id": map[string]any{
					"type":        "string",
					"description": "Opaque output_id returned in the truncated tool response.",
				},
				"offset": map[string]any{
					"type":        "integer",
					"description": "Byte offset to start reading from (default 0).",
					"minimum":     0,
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum bytes to return in this chunk (default 16384).",
					"minimum":     1,
				},
				"query": map[string]any{
					"type":        "string",
					"description": "Optional case-insensitive substring filter returning matching lines with line numbers.",
				},
			},
			"required": []string{"output_id"},
		},
	}
}
