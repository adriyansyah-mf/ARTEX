// Package datasets turns external security datasets into dataset entries
// (db.DatasetRow): HuggingFace datasets described by an AIRecon-compatible
// meta.json spec, and JSONL files. It does no database work; the server
// stores what it returns (db.InsertDatasetRows).
package datasets

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/Autumn-27/artex/db"
)

// Import size limits.
const (
	// DefaultMaxRows caps a HuggingFace import unless the spec sets max_rows.
	DefaultMaxRows = 50000
	// HardMaxRows caps any import.
	HardMaxRows = 500000
	// MaxJSONLLineBytes caps one JSONL line.
	MaxJSONLLineBytes = 4 << 20
)

// ErrInvalidSpec reports an unusable spec.
var ErrInvalidSpec = errors.New("invalid dataset spec")

// Fields maps the columns of a source row to an entry. It follows AIRecon's
// meta.json: flat query/answer/context columns (extra_fields are appended to
// the answer), a conversation column (conversations_field) or a single text
// column (text_field).
type Fields struct {
	Query              string   `json:"query,omitempty"`
	Answer             string   `json:"answer,omitempty"`
	Context            string   `json:"context,omitempty"`
	ExtraFields        []string `json:"extra_fields,omitempty"`
	ConversationsField string   `json:"conversations_field,omitempty"`
	TextField          string   `json:"text_field,omitempty"`
	TagsField          string   `json:"tags_field,omitempty"`
}

// Spec describes a dataset and how to import it. Unknown meta.json keys are
// ignored, so an AIRecon meta.json can be pasted as is.
type Spec struct {
	ID          string   `json:"id,omitempty"`
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	HFPath      string   `json:"hf_path,omitempty"`
	HFURL       string   `json:"hf_url,omitempty"`
	Config      string   `json:"config,omitempty"`
	Split       string   `json:"split,omitempty"`
	Category    string   `json:"category,omitempty"`
	License     string   `json:"license,omitempty"`
	Size        string   `json:"size,omitempty"`
	Tags        []string `json:"tags,omitempty"`
	Fields      Fields   `json:"fields"`
	Gated       bool     `json:"gated,omitempty"`
	MaxRows     int      `json:"max_rows,omitempty"`
	Notes       string   `json:"notes,omitempty"`
}

var hfPathRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*/[A-Za-z0-9][A-Za-z0-9._-]*$`)

// ParseSpec decodes a meta.json spec. Null field names (AIRecon writes
// "query": null next to conversations_field) are accepted.
func ParseSpec(data []byte) (*Spec, error) {
	var raw struct {
		Spec
		Fields struct {
			Query              *string  `json:"query"`
			Answer             *string  `json:"answer"`
			Context            *string  `json:"context"`
			ExtraFields        []string `json:"extra_fields"`
			ConversationsField *string  `json:"conversations_field"`
			TextField          *string  `json:"text_field"`
			TagsField          *string  `json:"tags_field"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidSpec, err)
	}
	s := raw.Spec
	deref := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	s.Fields = Fields{
		Query: deref(raw.Fields.Query), Answer: deref(raw.Fields.Answer), Context: deref(raw.Fields.Context),
		ExtraFields:        raw.Fields.ExtraFields,
		ConversationsField: deref(raw.Fields.ConversationsField),
		TextField:          deref(raw.Fields.TextField),
		TagsField:          deref(raw.Fields.TagsField),
	}
	if err := s.Normalize(); err != nil {
		return nil, err
	}
	return &s, nil
}

// Normalize trims the spec and validates what an import needs.
func (s *Spec) Normalize() error {
	s.Name = strings.TrimSpace(s.Name)
	s.HFPath = strings.Trim(strings.TrimSpace(s.HFPath), "/")
	s.HFPath = strings.TrimPrefix(s.HFPath, "https://huggingface.co/datasets/")
	s.Split = strings.TrimSpace(s.Split)
	s.Config = strings.TrimSpace(s.Config)
	if s.HFPath != "" && !hfPathRe.MatchString(s.HFPath) {
		return fmt.Errorf("%w: hf_path must look like owner/name", ErrInvalidSpec)
	}
	if s.Name == "" {
		s.Name = s.ID
	}
	if s.Name == "" {
		s.Name = s.HFPath
	}
	if s.MaxRows < 0 {
		return fmt.Errorf("%w: max_rows must not be negative", ErrInvalidSpec)
	}
	if s.MaxRows > HardMaxRows {
		s.MaxRows = HardMaxRows
	}
	return nil
}

// RowLimit is the number of rows an import of this spec keeps.
func (s *Spec) RowLimit() int {
	if s.MaxRows > 0 {
		return s.MaxRows
	}
	return DefaultMaxRows
}

// Slug is the dataset slug the spec suggests.
func (s *Spec) Slug() string {
	src := s.ID
	if src == "" {
		src = s.HFPath
		if s.Config != "" {
			src += "-" + s.Config
		}
	}
	if src == "" {
		src = s.Name
	}
	var b strings.Builder
	for _, r := range strings.ToLower(src) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '_', r == '-':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-._")
	for strings.Contains(out, "--") {
		out = strings.ReplaceAll(out, "--", "-")
	}
	if len(out) > db.MaxDatasetSlugRunes {
		out = strings.TrimRight(out[:db.MaxDatasetSlugRunes], "-._")
	}
	return out
}

// Common column names, tried in order when the spec names none.
var (
	queryKeys   = []string{"query", "question", "instruction", "prompt", "user", "input", "title"}
	answerKeys  = []string{"answer", "response", "output", "completion", "assistant", "outputs", "chosen", "content", "text"}
	contextKeys = []string{"context", "system", "inputs"}
	convKeys    = []string{"messages", "conversations", "conversation", "dialog"}
)

// MapRow turns one source row into an entry. ok is false when the row has no
// usable query and answer.
func (s *Spec) MapRow(row map[string]any) (db.DatasetRow, bool) {
	f := s.Fields
	var out db.DatasetRow
	switch {
	case f.ConversationsField != "":
		out = mapConversation(row[f.ConversationsField])
	case f.TextField != "":
		out = mapText(stringify(row[f.TextField]))
	case f.Query != "" || f.Answer != "":
		out.Query = stringify(row[f.Query])
		out.Answer = stringify(row[f.Answer])
	default:
		out = autoMap(row)
	}
	if f.Context != "" {
		if c := stringify(row[f.Context]); c != "" {
			out.Context = c
		}
	}
	if len(f.ExtraFields) > 0 {
		var b strings.Builder
		b.WriteString(out.Answer)
		for _, name := range f.ExtraFields {
			v := stringify(row[name])
			if v == "" || v == out.Answer || v == out.Query {
				continue
			}
			fmt.Fprintf(&b, "\n\n%s: %s", strings.ReplaceAll(name, "_", " "), v)
		}
		out.Answer = strings.TrimSpace(b.String())
	}
	tagsField := f.TagsField
	if tagsField == "" {
		tagsField = "tags"
	}
	out.Tags = stringList(row[tagsField])
	if c, ok := row["category"].(string); ok && strings.TrimSpace(c) != "" && len(c) <= 40 {
		out.Tags = append(out.Tags, c)
	}
	out.Query = strings.TrimSpace(out.Query)
	out.Answer = strings.TrimSpace(out.Answer)
	if out.Query == "" && out.Answer != "" {
		out.Query = firstLine(out.Answer, 300)
	}
	return out, out.Query != "" && out.Answer != ""
}

func autoMap(row map[string]any) db.DatasetRow {
	for _, k := range convKeys {
		if _, ok := row[k].([]any); ok {
			if r := mapConversation(row[k]); r.Query != "" {
				return r
			}
		}
	}
	var out db.DatasetRow
	pick := func(keys []string, skip string) (string, string) {
		for _, k := range keys {
			if k == skip {
				continue
			}
			if v := stringify(row[k]); v != "" {
				return k, v
			}
		}
		return "", ""
	}
	qk, q := pick(queryKeys, "")
	_, a := pick(answerKeys, qk)
	ck, c := pick(contextKeys, qk)
	out.Query, out.Answer = q, a
	if ck != "" && c != a {
		out.Context = c
	}
	if out.Answer == "" {
		if t := stringify(row["text"]); t != "" {
			return mapText(t)
		}
	}
	return out
}

// mapConversation reads a chat transcript: [{role|from, content|value}].
// System turns become the context, the first user turn the query and the
// assistant turns that follow it the answer.
func mapConversation(v any) db.DatasetRow {
	var out db.DatasetRow
	msgs, ok := v.([]any)
	if !ok {
		if s, isStr := v.(string); isStr {
			var parsed []any
			if json.Unmarshal([]byte(s), &parsed) == nil {
				msgs = parsed
			}
		}
	}
	var answers []string
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		role := strings.ToLower(firstString(mm, "role", "from", "speaker"))
		text := firstString(mm, "content", "value", "text")
		if text == "" {
			continue
		}
		switch role {
		case "system":
			if out.Context == "" {
				out.Context = text
			}
		case "user", "human", "prompter":
			if out.Query == "" {
				out.Query = text
			} else if len(answers) > 0 {
				answers = append(answers, "User: "+text)
			}
		case "assistant", "gpt", "bot", "model":
			if out.Query != "" {
				answers = append(answers, text)
			}
		}
	}
	out.Answer = strings.Join(answers, "\n\n")
	return out
}

var (
	llamaSysRe  = regexp.MustCompile(`(?s)<<SYS>>(.*?)<</SYS>>`)
	alpacaInsRe = regexp.MustCompile(`(?s)###\s*Instruction:\s*(.*?)\s*###\s*(?:Input:\s*(.*?)\s*###\s*)?Response:\s*(.*)`)
)

// mapText splits a single training text: Llama "[INST] q [/INST] a", Alpaca
// "### Instruction / ### Response", or else the first line as the query.
func mapText(t string) db.DatasetRow {
	var out db.DatasetRow
	t = strings.TrimSpace(t)
	if i := strings.Index(t, "[/INST]"); i >= 0 {
		q := t[:i]
		if m := llamaSysRe.FindStringSubmatch(q); m != nil {
			out.Context = strings.TrimSpace(m[1])
			q = llamaSysRe.ReplaceAllString(q, "")
		}
		q = strings.NewReplacer("<s>", "", "[INST]", "").Replace(q)
		out.Query = strings.TrimSpace(q)
		out.Answer = strings.TrimSpace(strings.ReplaceAll(t[i+len("[/INST]"):], "</s>", ""))
		return out
	}
	if m := alpacaInsRe.FindStringSubmatch(t); m != nil {
		out.Query, out.Context, out.Answer = strings.TrimSpace(m[1]), strings.TrimSpace(m[2]), strings.TrimSpace(m[3])
		return out
	}
	out.Query = firstLine(t, 300)
	out.Answer = t
	return out
}

func firstLine(s string, max int) string {
	s = strings.TrimSpace(s)
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		s = s[:i]
	}
	r := []rune(strings.TrimSpace(s))
	if len(r) > max {
		r = r[:max]
	}
	return string(r)
}

func firstString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if v := stringify(m[k]); v != "" {
			return v
		}
	}
	return ""
}

// stringify renders a cell: strings as is, lists one item per line, objects
// as compact JSON.
func stringify(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case []any:
		parts := make([]string, 0, len(t))
		for _, it := range t {
			if s := stringify(it); s != "" {
				parts = append(parts, "- "+s)
			}
		}
		return strings.Join(parts, "\n")
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			if s := stringify(t[k]); s != "" {
				parts = append(parts, k+": "+s)
			}
		}
		return strings.Join(parts, "; ")
	case bool, float64, json.Number:
		return fmt.Sprint(t)
	default:
		b, err := json.Marshal(t)
		if err != nil {
			return ""
		}
		return string(b)
	}
}

func stringList(v any) []string {
	switch t := v.(type) {
	case []any:
		out := make([]string, 0, len(t))
		for _, it := range t {
			if s, ok := it.(string); ok && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
		return out
	case string:
		var out []string
		for _, p := range strings.Split(t, ",") {
			if p = strings.TrimSpace(p); p != "" {
				out = append(out, p)
			}
		}
		return out
	}
	return nil
}

// ReadRows reads a JSONL file (one JSON object per line) or a JSON array of
// objects, maps each object with the spec, and hands the entries to sink in
// batches. Unusable lines are counted as skipped; a malformed file fails.
func (s *Spec) ReadRows(r io.Reader, batch int, sink func([]db.DatasetRow) error) (read, skipped int, err error) {
	if batch <= 0 {
		batch = 500
	}
	limit := s.RowLimit()
	br := bufio.NewReaderSize(r, 64<<10)
	first, err := peekNonSpace(br)
	if err != nil {
		if err == io.EOF {
			return 0, 0, fmt.Errorf("the file is empty")
		}
		return 0, 0, err
	}
	buf := make([]db.DatasetRow, 0, batch)
	flush := func() error {
		if len(buf) == 0 {
			return nil
		}
		err := sink(buf)
		buf = buf[:0]
		return err
	}
	add := func(obj map[string]any) error {
		row, ok := s.MapRow(obj)
		if !ok {
			skipped++
			return nil
		}
		read++
		buf = append(buf, row)
		if len(buf) >= batch {
			return flush()
		}
		return nil
	}
	if first == '[' {
		dec := json.NewDecoder(br)
		if _, err := dec.Token(); err != nil {
			return 0, 0, fmt.Errorf("invalid JSON array: %w", err)
		}
		for dec.More() && read < limit {
			var obj map[string]any
			if err := dec.Decode(&obj); err != nil {
				return read, skipped, fmt.Errorf("item %d: %w", read+skipped+1, err)
			}
			if err := add(obj); err != nil {
				return read, skipped, err
			}
		}
		return read, skipped, flush()
	}
	sc := bufio.NewScanner(br)
	sc.Buffer(make([]byte, 0, 64<<10), MaxJSONLLineBytes)
	line := 0
	for sc.Scan() && read < limit {
		line++
		text := bytes.TrimSpace(sc.Bytes())
		if len(text) == 0 {
			continue
		}
		var obj map[string]any
		if err := json.Unmarshal(text, &obj); err != nil {
			return read, skipped, fmt.Errorf("line %d: not a JSON object: %v", line, err)
		}
		if err := add(obj); err != nil {
			return read, skipped, err
		}
	}
	if err := sc.Err(); err != nil {
		return read, skipped, fmt.Errorf("line %d: %w", line+1, err)
	}
	return read, skipped, flush()
}

func peekNonSpace(br *bufio.Reader) (byte, error) {
	for {
		b, err := br.Peek(1)
		if err != nil {
			return 0, err
		}
		switch b[0] {
		case ' ', '\t', '\r', '\n':
			if _, err := br.ReadByte(); err != nil {
				return 0, err
			}
		case 0xEF: // UTF-8 BOM
			if bom, err := br.Peek(3); err == nil && bytes.Equal(bom, []byte{0xEF, 0xBB, 0xBF}) {
				if _, err := br.Discard(3); err != nil {
					return 0, err
				}
				continue
			}
			return b[0], nil
		default:
			return b[0], nil
		}
	}
}
