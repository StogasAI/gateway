package catalog

import (
	"bytes"
	"cmp"
	"encoding/json"
	"encoding/json/jsontext"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/maximhq/bifrost/transports/stogas/rawjson"
	"github.com/tidwall/gjson"
)

// How much of a request a model reads to classify it, in bytes. What a request is about shows in how its instructions
// and its messages begin. More would cost the customer more for the same answer, and an agent sends its whole
// conversation again with each request.
const (
	transcriptInstructions = 2 << 10
	transcriptTools        = 1 << 10
	transcriptMessage      = 4 << 10
	// transcriptMessages is for the newest messages together. The first and the newest one of the user stand beside them,
	// because the newest messages of an agent can all be results of its tools.
	transcriptMessages = 16 << 10
	// turnBytes is what a message counts beside its text, so that a list of empty ones ends too.
	turnBytes = 32
)

// Transcript is what a model that classifies the request reads of it: how the client's instructions begin, the names of
// its tools, the user's first message and the newest messages. These are the texts that the provider gets, without what
// a redaction replaced. The instructions that policies added are left out, because every request has the same.
func (r *ResolvedRequest) Transcript() string {
	body, list := r.RawBody(), "messages"
	if r.Route == RouteResponses {
		list = "input"
	}
	messages, _ := rawjson.Array(body[list])

	var out strings.Builder
	// The policies' text stands in front of the client's, or behind the first part of Claude Code's.
	added := strings.TrimSpace(r.instructions)
	instructions := texts{most: transcriptInstructions + len(r.instructions) + len(emptyLine)}
	instructions.read(body["instructions"], 0)
	if content, opens := openingSystemMessage(body[list]); opens {
		instructions.read(content, 0)
		messages = messages[1:]
	}
	instructions.text = bytes.TrimSpace(bytes.Replace(instructions.text, []byte(added), nil, 1))
	instructions.most = transcriptInstructions
	instructions.write(&out, "instructions")

	tools := texts{most: transcriptTools}
	for _, tool := range rawjson.Items(body["tools"]) {
		if tools.full() {
			break
		}
		tools.add(nameOfTool(tool))
	}
	tools.write(&out, "tools")

	if rawjson.Kind(body[list]) == '"' {
		said := texts{most: transcriptMessage}
		said.read(body[list], 0)
		said.write(&out, "user")
	}
	turns := map[int]string{}
	for at, left := len(messages)-1, transcriptMessages; at >= 0 && left > 0; at-- {
		turns[at] = messageTurn(messages[at], min(left, transcriptMessage))
		left -= len(turns[at]) + turnBytes
	}
	users := []int{slices.IndexFunc(messages, isUserMessage), len(messages) - 1}
	for users[1] >= 0 && !isUserMessage(messages[users[1]]) {
		users[1]--
	}
	for _, at := range users {
		if _, held := turns[at]; at >= 0 && !held {
			turns[at] = messageTurn(messages[at], transcriptMessage)
		}
	}
	next := 0
	for _, at := range slices.Sorted(maps.Keys(turns)) {
		if at > next {
			out.WriteString("[messages left out: " + strconv.Itoa(at-next) + "]\n")
		}
		out.WriteString(turns[at])
		next = at + 1
	}
	return out.String()
}

// messageTurn is a message of Chat Completions or an item of Responses in a transcript, or "" where it says nothing.
func messageTurn(raw json.RawMessage, most int) string {
	named := gjson.GetManyBytes(raw, "role", "type")
	name := cmp.Or(named[0].Str, named[1].Str)
	if name == "reasoning" {
		return "" // It is the model's own, and mostly ciphertext.
	}
	said := texts{most: most}
	said.read(raw, 0)
	var turn strings.Builder
	said.write(&turn, tagName(name))
	return turn.String()
}

func isUserMessage(raw json.RawMessage) bool { return gjson.GetBytes(raw, "role").Str == "user" }

// nameOfTool is the name of a tool, or the type of one that a provider runs.
func nameOfTool(raw json.RawMessage) string {
	named := gjson.GetManyBytes(raw, "name", "function.name", "custom.name", "type")
	return cmp.Or(named[0].Str, named[1].Str, named[2].Str, named[3].Str)
}

// tagName is a role or a type as a tag of the transcript. A client can write any text there.
func tagName(name string) string {
	if name == "" || len(name) > 64 || strings.Trim(name, "abcdefghijklmnopqrstuvwxyz_") != "" {
		return "message"
	}
	return name
}

// texts collects the texts of a value, each on a line of its own, until they are longer than most bytes.
type texts struct {
	text []byte
	most int
}

func (t *texts) full() bool { return len(t.text) > t.most }

func (t *texts) add(text string) {
	if text = strings.TrimSpace(text); text == "" {
		return
	}
	if len(t.text) > 0 {
		t.text = append(t.text, '\n')
	}
	t.text = append(t.text, text...)
}

// write writes the texts between tags, as far as they fit, and nothing without one.
func (t *texts) write(out *strings.Builder, tag string) {
	if len(t.text) == 0 {
		return
	}
	text, end := string(t.text), ""
	if t.full() {
		// The cut can go through a character.
		text, end = strings.ToValidUTF8(text[:t.most], ""), " [...]"
	}
	out.WriteString("<" + tag + ">\n" + text + end + "\n</" + tag + ">\n")
}

// spokenMembers are the members of messages, items and their parts that hold what a person, a model or a tool said, or the
// objects in which it stands. Others hold files, ciphertext and IDs.
var spokenMembers = []string{
	"action", "arguments", "commands", "content", "custom", "file", "filename", "function", "input", "name", "output",
	"queries", "query", "refusal", "text", "tool_calls", "transcript",
}

// textDepth is how many containers stand around a text of a message at most: the message, its calls, one of them and
// its function. Each further level would read all of its content once more.
const textDepth = 4

// read adds the texts of a value, and the type of a part that holds none, such as an image.
func (t *texts) read(raw json.RawMessage, depth int) {
	switch kind := rawjson.Kind(raw); {
	case t.full():
	case kind == '"':
		// A byte of a text takes at most six in JSON, so the texts are full with these, and the rest need not be read.
		raw = bytes.TrimLeft(raw, " \t\r\n")
		text, _ := jsontext.AppendUnquote(nil, raw[:min(len(raw), 6*(t.most-len(t.text)+1)+1)])
		t.add(string(text))
	case depth == textDepth:
	case kind == '[':
		for _, item := range rawjson.Items(raw) {
			if t.read(item, depth+1); t.full() {
				return
			}
		}
	case kind == '{':
		before := len(t.text)
		for name, value := range rawjson.Fields(raw) {
			if slices.Contains(spokenMembers, name) {
				t.read(value, depth+1)
			}
			if t.full() {
				return
			}
		}
		if part := gjson.GetBytes(raw, "type").Str; len(t.text) == before && part != "" && !strings.HasSuffix(part, "text") {
			t.add("[" + tagName(part) + "]")
		}
	}
}
