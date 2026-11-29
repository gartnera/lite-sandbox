package mockmodel

import (
	"encoding/json"
	"net/http"
	"sort"
	"strings"
)

// geminiProtocol is the Gemini API wire format
// (POST <base>/v1beta/models/<model>:generateContent, or
// :streamGenerateContent, streamed as SSE with ?alt=sse and as a JSON array
// without it), which Antigravity CLI speaks with modelProvider "gemini" and
// GOOGLE_GEMINI_BASE_URL. Tools are tools[].functionDeclarations[]; the model
// calls one with a functionCall part, and the client feeds the result back as
// a functionResponse part. Keys are camelCase on the wire, though the API
// also accepts snake_case, so both are read.
type geminiProtocol struct {
	stream bool // :streamGenerateContent
	sse    bool // ?alt=sse
}

type geminiRequest struct {
	Contents          []geminiContent `json:"contents"`
	SystemInstruction *geminiContent  `json:"systemInstruction"`
	SystemSnake       *geminiContent  `json:"system_instruction"`
	Tools             []geminiTool    `json:"tools"`
}

type geminiTool struct {
	FunctionDeclarations []geminiFunctionDeclaration `json:"functionDeclarations"`
	FunctionSnake        []geminiFunctionDeclaration `json:"function_declarations"`
}

type geminiFunctionDeclaration struct {
	Name                 string          `json:"name"`
	Parameters           json.RawMessage `json:"parameters"`
	ParametersJSONSchema json.RawMessage `json:"parametersJsonSchema"`
}

type geminiContent struct {
	Role  string       `json:"role,omitempty"`
	Parts []geminiPart `json:"parts"`
}

type geminiPart struct {
	Text             *string                 `json:"text,omitempty"`
	FunctionCall     *geminiFunctionCall     `json:"functionCall,omitempty"`
	FunctionResponse *geminiFunctionResponse `json:"functionResponse,omitempty"`
	ResponseSnake    *geminiFunctionResponse `json:"function_response,omitempty"`
}

type geminiFunctionCall struct {
	ID   string          `json:"id,omitempty"`
	Name string          `json:"name"`
	Args json.RawMessage `json:"args"`
}

type geminiFunctionResponse struct {
	ID       string          `json:"id,omitempty"`
	Name     string          `json:"name"`
	Response json.RawMessage `json:"response"`
}

type geminiResponse struct {
	Candidates    []geminiCandidate `json:"candidates"`
	UsageMetadata geminiUsage       `json:"usageMetadata"`
	ModelVersion  string            `json:"modelVersion"`
	ResponseID    string            `json:"responseId"`
}

type geminiCandidate struct {
	Content      geminiContent `json:"content"`
	FinishReason string        `json:"finishReason"`
	Index        int           `json:"index"`
}

type geminiUsage struct {
	PromptTokenCount     int `json:"promptTokenCount"`
	CandidatesTokenCount int `json:"candidatesTokenCount"`
	TotalTokenCount      int `json:"totalTokenCount"`
}

func (geminiProtocol) name() string { return "gemini" }

func (g geminiProtocol) parse(body []byte) (parsed, error) {
	var req geminiRequest
	if err := json.Unmarshal(body, &req); err != nil {
		return parsed{}, err
	}
	out := parsed{tools: map[string]bool{}, schemas: map[string]string{}, stream: g.stream}
	for _, tool := range req.Tools {
		for _, fd := range append(tool.FunctionDeclarations, tool.FunctionSnake...) {
			if fd.Name != "" {
				out.tools[fd.Name] = true
				schema := fd.Parameters
				if len(schema) == 0 {
					schema = fd.ParametersJSONSchema
				}
				out.schemas[fd.Name] = string(schema)
			}
		}
	}
	var texts []string
	for _, sys := range []*geminiContent{req.SystemInstruction, req.SystemSnake} {
		if sys != nil {
			texts = append(texts, partsText(sys.Parts)...)
		}
	}
	for _, c := range req.Contents {
		texts = append(texts, partsText(c.Parts)...)
		for _, p := range c.Parts {
			fr := p.FunctionResponse
			if fr == nil {
				fr = p.ResponseSnake
			}
			if fr != nil {
				res := strings.Join(jsonStrings(fr.Response), "\n")
				out.results = append(out.results, res)
				texts = append(texts, res)
			}
		}
	}
	out.text = strings.Join(texts, "\n")
	return out, nil
}

func partsText(parts []geminiPart) []string {
	var out []string
	for _, p := range parts {
		if p.Text != nil {
			out = append(out, *p.Text)
		}
	}
	return out
}

// jsonStrings returns every string value in a JSON document, depth first
// (object members in key order), so a function response's text can be
// matched without the escaping a re-encoded document would add.
func jsonStrings(raw json.RawMessage) []string {
	var v any
	if json.Unmarshal(raw, &v) != nil {
		return []string{string(raw)}
	}
	var out []string
	var walk func(any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			out = append(out, x)
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				walk(x[k])
			}
		}
	}
	walk(v)
	return out
}

func (g geminiProtocol) respond(w http.ResponseWriter, req parsed, r reply, modelID string) error {
	var part geminiPart
	if r.call != nil {
		args, err := marshalArgs(r.call)
		if err != nil {
			return err
		}
		part.FunctionCall = &geminiFunctionCall{ID: chatCallID(r.callIndex), Name: r.call.Name, Args: json.RawMessage(args)}
	} else {
		text := r.text
		part.Text = &text
	}
	resp := geminiResponse{
		Candidates: []geminiCandidate{{
			Content:      geminiContent{Role: "model", Parts: []geminiPart{part}},
			FinishReason: "STOP",
		}},
		UsageMetadata: geminiUsage{PromptTokenCount: 1, CandidatesTokenCount: 1, TotalTokenCount: 2},
		ModelVersion:  modelID,
		ResponseID:    "mock-response",
	}
	switch {
	case !g.stream:
		return writeJSON(w, resp)
	case g.sse:
		newSSE(w).event("", resp)
		return nil
	default:
		return writeJSON(w, []geminiResponse{resp})
	}
}

// serveGeminiAux answers the Gemini API's auxiliary requests a client may
// make around generateContent: model metadata (GET .../models and
// .../models/<name>) and token counting (POST ...:countTokens), under the
// API's versioned paths (/v1beta, /v1alpha). It reports whether it handled
// the request.
func serveGeminiAux(w http.ResponseWriter, r *http.Request, modelID string) bool {
	path := r.URL.Path
	if !strings.Contains(path, "/v1beta/") && !strings.Contains(path, "/v1alpha/") {
		return false
	}
	model := func(name string) map[string]any {
		return map[string]any{
			"name": "models/" + name, "displayName": name, "version": "1",
			"inputTokenLimit": 1048576, "outputTokenLimit": 65536,
			"supportedGenerationMethods": []string{"generateContent", "countTokens"},
		}
	}
	switch {
	case r.Method == http.MethodPost && strings.HasSuffix(path, ":countTokens"):
		_ = writeJSON(w, map[string]any{"totalTokens": 1})
	case r.Method == http.MethodGet && strings.HasSuffix(path, "/models"):
		_ = writeJSON(w, map[string]any{"models": []any{model(modelID)}})
	case r.Method == http.MethodGet && strings.Contains(path, "/models/"):
		_ = writeJSON(w, model(path[strings.LastIndex(path, "/models/")+len("/models/"):]))
	default:
		return false
	}
	return true
}
