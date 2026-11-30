package mockmodel

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
)

func post(t *testing.T, url string, body map[string]any) string {
	t.Helper()
	b, _ := json.Marshal(body)
	resp, err := http.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatalf("POST failed: %v", err)
	}
	defer resp.Body.Close()
	var out bytes.Buffer
	_, _ = out.ReadFrom(resp.Body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("POST %s: status %d: %s", url, resp.StatusCode, out.String())
	}
	return out.String()
}

// client models how one harness family speaks to the mock: how it declares a
// tool, how it appends a tool result to the transcript, and how it reads a tool
// call / text out of the reply.
type client struct {
	path string
	// streamPath, when set, is the path for a streamed request (the Gemini
	// API streams from a different method rather than on a body flag).
	streamPath string
	tool       func(name string) any
	request    func(stream bool, tools []any, transcript []any) map[string]any
	result     func(callIdx int, content any) any
	hasCall    func(body, name, args string) bool
	hasText    func(body, text string) bool
	sseMarkers []string
}

var clients = map[string]client{
	"chat": {
		path: "/chat/completions",
		tool: func(name string) any {
			return map[string]any{"type": "function", "function": map[string]any{"name": name, "parameters": map[string]any{}}}
		},
		request: func(stream bool, tools []any, transcript []any) map[string]any {
			req := map[string]any{"stream": stream, "messages": append([]any{map[string]any{"role": "system", "content": "SYS"}}, transcript...)}
			if tools != nil {
				req["tools"] = tools
			}
			return req
		},
		result: func(i int, content any) any {
			return map[string]any{"role": "tool", "tool_call_id": chatCallID(i), "content": content}
		},
		hasCall: func(body, name, args string) bool {
			return strings.Contains(body, `"tool_calls"`) && strings.Contains(body, `"name":"`+name+`"`) && strings.Contains(body, jsonEscape(args))
		},
		hasText: func(body, text string) bool {
			return strings.Contains(body, `"content":`+quote(text)) && !strings.Contains(body, `"tool_calls":[`)
		},
		sseMarkers: []string{"data: {", "data: [DONE]"},
	},
	"responses": {
		path: "/responses",
		tool: func(name string) any {
			return map[string]any{"type": "function", "name": name, "parameters": map[string]any{}}
		},
		request: func(stream bool, tools []any, transcript []any) map[string]any {
			req := map[string]any{"stream": stream, "input": transcript, "store": false, "instructions": "SYS"}
			if tools != nil {
				req["tools"] = tools
			}
			return req
		},
		result: func(i int, content any) any {
			return map[string]any{"type": "function_call_output", "call_id": chatCallID(i), "output": content}
		},
		hasCall: func(body, name, args string) bool {
			return strings.Contains(body, `"type":"function_call"`) && strings.Contains(body, `"name":"`+name+`"`) && strings.Contains(body, jsonEscape(args))
		},
		hasText: func(body, text string) bool {
			return strings.Contains(body, `"type":"output_text"`) && strings.Contains(body, quote(text)) && !strings.Contains(body, `"function_call"`)
		},
		sseMarkers: []string{"event: response.created", "event: response.output_item.done", "event: response.completed"},
	},
	"messages": {
		path: "/messages",
		tool: func(name string) any {
			return map[string]any{"name": name, "input_schema": map[string]any{"type": "object"}}
		},
		request: func(stream bool, tools []any, transcript []any) map[string]any {
			req := map[string]any{"stream": stream, "messages": transcript, "max_tokens": 100,
				"system": []any{map[string]any{"type": "text", "text": "SYS"}}}
			if tools != nil {
				req["tools"] = tools
			}
			return req
		},
		result: func(i int, content any) any {
			return map[string]any{"role": "user", "content": []any{
				map[string]any{"type": "tool_result", "tool_use_id": "toolu_1", "content": content},
			}}
		},
		hasCall: func(body, name, args string) bool {
			return strings.Contains(body, `"type":"tool_use"`) && strings.Contains(body, `"name":"`+name+`"`) && (strings.Contains(body, args) || strings.Contains(body, jsonEscape(args)))
		},
		hasText: func(body, text string) bool {
			return strings.Contains(body, quote(text)) && !strings.Contains(body, `"tool_use"`)
		},
		sseMarkers: []string{"event: message_start", "event: content_block_delta", "event: message_stop"},
	},
	"gemini": {
		path:       "/v1beta/models/gemini-x:generateContent",
		streamPath: "/v1beta/models/gemini-x:streamGenerateContent?alt=sse",
		tool: func(name string) any {
			return map[string]any{"functionDeclarations": []any{map[string]any{"name": name, "parameters": map[string]any{"type": "OBJECT"}}}}
		},
		request: func(stream bool, tools []any, transcript []any) map[string]any {
			var contents []any
			for _, m := range transcript {
				msg := m.(map[string]any)
				if _, ok := msg["content"]; ok {
					msg = map[string]any{"role": "user", "parts": []any{map[string]any{"text": msg["content"]}}}
				}
				contents = append(contents, msg)
			}
			req := map[string]any{"contents": contents, "systemInstruction": map[string]any{"parts": []any{map[string]any{"text": "SYS"}}}}
			if tools != nil {
				req["tools"] = tools
			}
			return req
		},
		result: func(i int, content any) any {
			return map[string]any{"role": "user", "parts": []any{map[string]any{"functionResponse": map[string]any{
				"id": chatCallID(i), "name": "x_bash", "response": map[string]any{"output": flattenParts(content)},
			}}}}
		},
		hasCall: func(body, name, args string) bool {
			return strings.Contains(body, `"functionCall"`) && strings.Contains(body, `"name":"`+name+`"`) && strings.Contains(body, `"args":`+args)
		},
		hasText: func(body, text string) bool {
			return strings.Contains(body, `"text":`+quote(text)) && !strings.Contains(body, `"functionCall"`)
		},
		sseMarkers: []string{"data: {"},
	},
}

// url is the endpoint c posts a request to.
func (c client) url(base string, stream bool) string {
	if stream && c.streamPath != "" {
		return base + c.streamPath
	}
	return base + c.path
}

// flattenParts flattens a test result given as content parts to its text.
func flattenParts(content any) any {
	parts, ok := content.([]any)
	if !ok {
		return content
	}
	var texts []string
	for _, p := range parts {
		texts = append(texts, p.(map[string]any)["text"].(string))
	}
	return strings.Join(texts, "\n")
}

func quote(s string) string      { b, _ := json.Marshal(s); return string(b) }
func jsonEscape(s string) string { q := quote(s); return q[1 : len(q)-1] }

// TestScriptedConversation walks a full conversation — a side request, two
// scripted tool calls, and the final answer — on every protocol, streaming and
// not, and checks the normalized Turn records come out identical.
func TestScriptedConversation(t *testing.T) {
	for proto, c := range clients {
		for _, stream := range []bool{false, true} {
			t.Run(proto+"/"+map[bool]string{false: "json", true: "sse"}[stream], func(t *testing.T) {
				srv := Start(Script{
					ToolCalls: []ToolCall{
						{Name: "x_bash", Arguments: map[string]string{"command": "false"}},
						{Name: "x_bash", Arguments: map[string]string{"command": "echo hi"}},
					},
					FinalText: func(results []string) string { return "done: " + strings.Join(results, "|") },
					SideText:  "Title",
				})
				defer srv.Close()
				url := c.url(srv.BaseURL, stream)
				tools := []any{c.tool("x_bash")}

				// Side request (no tools) gets the canned text and consumes no tool call.
				body := post(t, url, c.request(stream, nil, []any{}))
				if !c.hasText(body, "Title") {
					t.Errorf("side request got wrong reply: %s", body)
				}

				// Turn 1: first tool call.
				transcript := []any{map[string]any{"role": "user", "content": "go"}}
				body = post(t, url, c.request(stream, tools, transcript))
				if !c.hasCall(body, "x_bash", `{"command":"false"}`) {
					t.Errorf("turn 1 should issue the first tool call: %s", body)
				}
				if stream {
					for _, m := range c.sseMarkers {
						if !strings.Contains(body, m) {
							t.Errorf("streaming reply missing %q: %s", m, body)
						}
					}
				} else if !strings.HasPrefix(strings.TrimSpace(body), "{") {
					t.Errorf("non-streaming reply is not a JSON object: %s", body)
				}

				// Turn 2: one result present → second tool call.
				transcript = append(transcript, c.result(0, "error"))
				body = post(t, url, c.request(stream, tools, transcript))
				if !c.hasCall(body, "x_bash", `{"command":"echo hi"}`) {
					t.Errorf("turn 2 should issue the second tool call: %s", body)
				}

				// Turn 3: both results present (one as content parts) → final text.
				transcript = append(transcript, c.result(1, []any{map[string]any{"type": "text", "text": "hi"}}))
				body = post(t, url, c.request(stream, tools, transcript))
				if !c.hasText(body, "done: error|hi") {
					t.Errorf("turn 3 should be the final answer: %s", body)
				}

				if got := len(srv.Turns()); got != 4 {
					t.Errorf("expected 4 recorded turns, got %d", got)
				}
				agent := srv.AgentTurns()
				if len(agent) != 3 {
					t.Fatalf("expected 3 agent turns, got %d", len(agent))
				}
				if agent[0].Protocol != proto {
					t.Errorf("Protocol = %q, want %q", agent[0].Protocol, proto)
				}
				if !agent[0].Tools["x_bash"] {
					t.Errorf("Tools missing offered tool: %v", agent[0].Tools)
				}
				if !strings.Contains(agent[0].Text, "SYS") || !strings.Contains(agent[0].Text, "go") {
					t.Errorf("Text should carry the system prompt and the user message: %q", agent[0].Text)
				}
				if answer, ok := srv.AnswerTurn(); !ok || !answer.Final || len(answer.ToolResults) != 2 {
					t.Errorf("AnswerTurn = %+v, %v; want the final turn with 2 results", answer, ok)
				}
				if got := agent[2].ToolResults; strings.Join(got, ",") != "error,hi" {
					t.Errorf("ToolResults = %v", got)
				}
			})
		}
	}
}

// TestStreamsDecode checks each streamed reply is well-formed SSE whose data
// payloads are valid JSON.
func TestStreamsDecode(t *testing.T) {
	for proto, c := range clients {
		t.Run(proto, func(t *testing.T) {
			srv := Start(Script{ToolCalls: []ToolCall{{Name: "x", Arguments: map[string]any{"a": 1}}}})
			defer srv.Close()
			body := post(t, c.url(srv.BaseURL, true), c.request(true, []any{c.tool("x")}, []any{}))
			n := 0
			for _, line := range strings.Split(body, "\n") {
				if !strings.HasPrefix(line, "data: ") || line == "data: [DONE]" {
					continue
				}
				var v map[string]any
				if err := json.Unmarshal([]byte(line[len("data: "):]), &v); err != nil {
					t.Errorf("bad data payload %q: %v", line, err)
				}
				n++
			}
			if n == 0 {
				t.Errorf("no data events in %s", body)
			}
		})
	}
}

func TestUnknownPathIs404(t *testing.T) {
	srv := Start(Script{})
	defer srv.Close()
	for _, req := range []struct{ method, path string }{{"GET", "/models"}, {"GET", "/messages"}, {"POST", "/embeddings"}} {
		r, _ := http.NewRequest(req.method, srv.BaseURL+req.path, nil)
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusNotFound {
			t.Errorf("%s %s: expected 404, got %d", req.method, req.path, resp.StatusCode)
		}
	}
}

// TestGivesUpWithoutResults checks a harness that never feeds a tool result
// back gets a self-describing final answer instead of an endless loop.
func TestGivesUpWithoutResults(t *testing.T) {
	srv := Start(Script{ToolCalls: []ToolCall{{Name: "x", Arguments: map[string]any{}}}})
	defer srv.Close()
	c := clients["chat"]
	var body string
	for i := 0; i < srv.maxAgentTurns()+1; i++ {
		body = post(t, srv.BaseURL+c.path, c.request(false, []any{c.tool("x")}, []any{}))
	}
	if !strings.Contains(body, "mock: giving up") || strings.Contains(body, `"tool_calls":[`) {
		t.Errorf("expected the mock to give up: %s", body)
	}
	if _, ok := srv.AnswerTurn(); ok {
		t.Error("giving up must not count as the answer turn")
	}
}

// TestSideTools checks a request offering only Script.SideTools (Grok Build's
// session_title) is answered as a side request: it takes no scripted call and
// is not an agent turn.
func TestSideTools(t *testing.T) {
	srv := Start(Script{ToolCalls: []ToolCall{{Name: "x", Arguments: map[string]any{}}}, SideTools: []string{"session_title"}})
	defer srv.Close()
	c := clients["chat"]
	body := post(t, srv.BaseURL+c.path, c.request(false, []any{c.tool("session_title")}, []any{}))
	if c.hasCall(body, "x", "{}") || !c.hasText(body, "mock") {
		t.Errorf("side request got a scripted call instead of SideText: %s", body)
	}
	if n := len(srv.AgentTurns()); n != 0 {
		t.Errorf("side request counted as %d agent turn(s)", n)
	}
	body = post(t, srv.BaseURL+c.path, c.request(false, []any{c.tool("x"), c.tool("session_title")}, []any{}))
	if !c.hasCall(body, "x", "{}") {
		t.Errorf("agent turn offering a side tool among others did not get the scripted call: %s", body)
	}
}

// TestResponsesCustomTool covers Responses custom tools (Codex's freeform
// apply_patch): offered ones are recorded, a scripted call to one comes back
// as a custom_tool_call carrying the string input verbatim, and its
// custom_tool_call_output counts as the call's result.
func TestResponsesCustomTool(t *testing.T) {
	const patch = "*** Begin Patch\n*** Add File: a.txt\n+x\n*** End Patch\n"
	s := Start(Script{ToolCalls: []ToolCall{{Name: "apply_patch", Arguments: patch}}})
	defer s.Close()
	tools := []any{map[string]any{"type": "custom", "name": "apply_patch"}}
	user := map[string]any{"role": "user", "content": "go"}

	for _, stream := range []bool{false, true} {
		body := post(t, s.BaseURL+"/responses", map[string]any{"stream": stream, "tools": tools, "input": []any{user}})
		if !strings.Contains(body, `"type":"custom_tool_call"`) || !strings.Contains(body, `"input":`+quote(patch)) {
			t.Errorf("stream=%v: no custom_tool_call with the patch as input: %s", stream, body)
		}
	}
	if !s.Turns()[0].Tools["apply_patch"] {
		t.Errorf("custom tool not recorded as offered: %v", s.Turns()[0].Tools)
	}

	output := map[string]any{"type": "custom_tool_call_output", "call_id": chatCallID(0), "output": "patched"}
	body := post(t, s.BaseURL+"/responses", map[string]any{"tools": tools, "input": []any{user, output}})
	if strings.Contains(body, "custom_tool_call") {
		t.Errorf("custom_tool_call_output not taken as the result: %s", body)
	}
	if turn, ok := s.AnswerTurn(); !ok || len(turn.ToolResults) != 1 || turn.ToolResults[0] != "patched" {
		t.Errorf("answer turn = %+v, %v", turn, ok)
	}
}

// TestGeminiAux covers the Gemini API requests around generateContent: model
// metadata, token counting, and a stream requested without alt=sse (a JSON
// array of responses).
func TestGeminiAux(t *testing.T) {
	srv := Start(Script{ToolCalls: []ToolCall{{Name: "x", Arguments: map[string]any{}}}})
	defer srv.Close()
	for _, path := range []string{"/v1beta/models", "/v1beta/models/gemini-x"} {
		resp, err := http.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Errorf("GET %s: %d", path, resp.StatusCode)
		}
	}
	if body := post(t, srv.URL+"/v1beta/models/gemini-x:countTokens", map[string]any{}); !strings.Contains(body, "totalTokens") {
		t.Errorf("countTokens: %s", body)
	}
	c := clients["gemini"]
	body := post(t, srv.URL+"/v1beta/models/gemini-x:streamGenerateContent", c.request(true, []any{c.tool("x")}, []any{}))
	if !strings.HasPrefix(strings.TrimSpace(body), "[") || !c.hasCall(body, "x", "{}") {
		t.Errorf("stream without alt=sse should be a JSON array with the call: %s", body)
	}
	if len(srv.Unhandled()) != 0 {
		t.Errorf("unhandled: %v", srv.Unhandled())
	}
}

// TestAlternatives checks a scripted call is issued under the first of its
// spellings the harness offered.
func TestAlternatives(t *testing.T) {
	call := ToolCall{Name: "a", Arguments: map[string]any{"v": 1}, Alternatives: []ToolCall{
		{Name: "b", Arguments: map[string]any{"v": 2}},
		{Name: "c", Arguments: map[string]any{"v": 3}},
	}}
	c := clients["chat"]
	for offered, want := range map[string]string{"a": `{"v":1}`, "c": `{"v":3}`, "z": `{"v":1}`} {
		srv := Start(Script{ToolCalls: []ToolCall{call}})
		body := post(t, srv.BaseURL+c.path, c.request(false, []any{c.tool(offered)}, []any{}))
		srv.Close()
		name := map[string]string{"a": "a", "c": "c", "z": "a"}[offered]
		if !c.hasCall(body, name, want) {
			t.Errorf("offered %s: want %s %s, got %s", offered, name, want, body)
		}
	}
}
