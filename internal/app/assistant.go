package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

const assistantScopeReply = "I can only help with GoMonitor tasks: finding public sites and preparing website monitors."

type assistantTurn struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type assistantRequest struct {
	Message string          `json:"message"`
	History []assistantTurn `json:"history"`
}

type pendingMonitor struct {
	Name     string `json:"name"`
	URL      string `json:"url"`
	Interval int    `json:"intervalSeconds"`
	Timeout  int    `json:"timeoutSeconds"`
	Expected []int  `json:"expectedStatusCodes"`
	Keyword  string `json:"expectedKeyword"`
}

type pendingDelete struct {
	MonitorID string `json:"monitorId"`
	Name      string `json:"name"`
	URL       string `json:"url"`
}

type assistantPendingAction struct {
	Type    string          `json:"type"`
	Monitor *pendingMonitor `json:"monitor,omitempty"`
	Delete  *pendingDelete  `json:"delete,omitempty"`
}

type assistantSiteResult struct {
	Name           string     `json:"name"`
	URL            string     `json:"url"`
	Category       string     `json:"category"`
	Status         string     `json:"status"`
	LastCheckedAt  *time.Time `json:"lastCheckedAt"`
	ResponseTimeMS *int       `json:"responseTimeMs"`
}

type assistantSiteSearch struct {
	Results         []assistantSiteResult `json:"results"`
	RequestedStatus string                `json:"requestedStatus,omitempty"`
}

type groqMessage struct {
	Role       string         `json:"role"`
	Content    string         `json:"content,omitempty"`
	ToolCallID string         `json:"tool_call_id,omitempty"`
	Name       string         `json:"name,omitempty"`
	ToolCalls  []groqToolCall `json:"tool_calls,omitempty"`
}

type groqToolCall struct {
	ID       string `json:"id"`
	Type     string `json:"type"`
	Function struct {
		Name      string `json:"name"`
		Arguments string `json:"arguments"`
	} `json:"function"`
}

type groqResponse struct {
	Choices []struct {
		Message struct {
			Content   string         `json:"content"`
			ToolCalls []groqToolCall `json:"tool_calls"`
		} `json:"message"`
	} `json:"choices"`
}

func inAssistantScope(s string) bool {
	s = strings.ToLower(s)
	for _, word := range []string{"monitor", "website", "site", "domain", "url", "endpoint", "uptime", "outage", "incident", "public", "check", "search", "find", "lookup", "service", "remove", "delete", "add", "append", "create", "pause", "resume", "edit", "bank", "down", "up", "working"} {
		if strings.Contains(s, word) {
			return true
		}
	}
	return false
}

func (c Config) assistant(w http.ResponseWriter, r *http.Request) {
	var in assistantRequest
	if body(r, &in) != nil || strings.TrimSpace(in.Message) == "" || len(in.Message) > 1200 || len(in.History) > 10 {
		write(w, http.StatusBadRequest, map[string]string{"error": "send a message up to 1200 characters and at most 10 recent turns"})
		return
	}
	key := "gomonitor:ratelimit:assistant:" + uid(r)
	count, err := c.Redis.Incr(r.Context(), key).Result()
	if err == nil && count == 1 {
		err = c.Redis.Expire(r.Context(), key, time.Minute).Err()
	}
	if err != nil {
		write(w, http.StatusServiceUnavailable, map[string]string{"error": "assistant temporarily unavailable"})
		return
	}
	if count > 15 {
		w.Header().Set("Retry-After", "60")
		write(w, http.StatusTooManyRequests, map[string]string{"error": "too many assistant requests; wait a minute and retry"})
		return
	}
	if !inAssistantScope(in.Message) {
		if message, ok := casualAssistantReply(in.Message); ok {
			write(w, http.StatusOK, map[string]string{"message": message})
			return
		}
		write(w, http.StatusOK, map[string]any{"message": assistantScopeReply})
		return
	}
	apiKey := strings.TrimSpace(os.Getenv("GROQ_API_KEY"))
	if apiKey == "" {
		write(w, http.StatusServiceUnavailable, map[string]string{"error": "GoMonitor assistant is not configured yet; add GROQ_API_KEY to your local .env"})
		return
	}
	messages := []groqMessage{{Role: "system", Content: "You are GoMonitor's assistant. First interpret the user's meaning, silently fix obvious spelling mistakes, and map equivalent action words: check/search/find/lookup mean search the public directory; add/append/create mean prepare a personal monitor; delete/remove mean prepare removal of a personal monitor. Do not require exact wording. Help only with those GoMonitor tasks. For greetings or thanks, reply briefly and politely, then offer the capabilities as bullets. Refuse unrelated requests. Never invent check results or claim a monitor was added/removed. Always use tools for status and monitor lookup. For adding/removing, call the matching prepare tool and say it will happen only after confirmation in the UI. Never ask for, repeat, or process secrets."}}
	for _, turn := range in.History {
		if (turn.Role != "user" && turn.Role != "assistant") || len(turn.Content) > 1200 {
			continue
		}
		messages = append(messages, groqMessage{Role: turn.Role, Content: turn.Content})
	}
	messages = append(messages, groqMessage{Role: "user", Content: strings.TrimSpace(in.Message)})
	tools := assistantTools()
	for round := 0; round < 2; round++ {
		answer, callErr := c.groqCompletion(r.Context(), apiKey, messages, tools)
		if callErr != nil {
			write(w, http.StatusBadGateway, map[string]string{"error": "GoMonitor assistant could not reach Groq; please try again"})
			return
		}
		response := answer.Choices[0].Message
		if len(response.ToolCalls) == 0 {
			message := strings.TrimSpace(response.Content)
			if message == "" {
				message = assistantScopeReply
			}
			write(w, http.StatusOK, map[string]string{"message": message})
			return
		}
		messages = append(messages, groqMessage{Role: "assistant", Content: response.Content, ToolCalls: response.ToolCalls})
		for _, call := range response.ToolCalls {
			result, pending, toolErr := c.executeAssistantTool(r.Context(), uid(r), call)
			if pending != nil {
				message := "Review these settings and confirm before I create the monitor."
				if pending.Type == "remove_monitor" {
					message = "Review this monitor and confirm before I remove it."
				}
				write(w, http.StatusOK, map[string]any{"message": message, "pendingAction": pending})
				return
			}
			if toolErr != nil {
				result = map[string]string{"error": toolErr.Error()}
			}
			if call.Function.Name == "search_public_sites" && toolErr == nil {
				if search, ok := result.(assistantSiteSearch); ok {
					message := "Latest recorded public site check"
					if len(search.Results) == 0 {
						message = "No matching public sites were found."
					}
					if search.RequestedStatus == "DOWN" && len(search.Results) > 0 {
						message = "No matching public sites are currently marked down; here are their latest recorded checks."
					}
					write(w, http.StatusOK, map[string]any{"message": message, "siteResults": search.Results})
					return
				}
			}
			encoded, _ := json.Marshal(result)
			messages = append(messages, groqMessage{Role: "tool", ToolCallID: call.ID, Name: call.Function.Name, Content: string(encoded)})
		}
	}
	write(w, http.StatusOK, map[string]string{"message": "I can help search GoMonitor’s public sites or prepare a monitor. Please try that request again."})
}

func normalizePublicQuery(query string) string {
	words := strings.Fields(strings.ToLower(query))
	ignored := map[string]bool{"give": true, "any": true, "me": true, "find": true, "show": true, "check": true, "is": true, "are": true, "the": true, "a": true, "an": true, "which": true, "that": true, "currently": true, "working": true, "down": true, "up": true, "site": true, "sites": true, "website": true, "websites": true, "public": true, "status": true, "status?": true, "banking": true, "bank": true, "banks": true, "please": true, "of": true, "in": true, "on": true}
	kept := make([]string, 0, len(words))
	for _, word := range words {
		word = strings.Trim(word, ".,!?;:")
		if !ignored[word] {
			kept = append(kept, word)
		}
	}
	if len(kept) == 0 {
		return "bank"
	}
	return strings.Join(kept, " ")
}

func casualAssistantReply(message string) (string, bool) {
	clean := strings.ToLower(strings.TrimSpace(message))
	clean = strings.Trim(clean, " .,!?:;\t\n")
	switch clean {
	case "hi", "hello", "hey", "hiya", "good morning", "good afternoon", "good evening", "howdy":
		return "Hi! I can help with GoMonitor:\n• Search the latest public site status\n• Prepare a website or API monitor\n• Prepare removal of one of your monitors\n\nTry: “Check Flipkart.”", true
	case "thanks", "thank you", "thx", "ty":
		return "You're welcome! I can also search public site statuses or help manage your monitors.", true
	case "how are you", "how are you doing":
		return "Doing well and ready to help with GoMonitor. I can search public site statuses, prepare monitors, or prepare monitor removal.", true
	case "what can you do", "what can you help with", "capabilities", "options", "help":
		return "I can help with GoMonitor:\n• Search the latest public site status\n• Prepare a website or API monitor for your confirmation\n• Prepare removal of one of your monitors for your confirmation\n\nTry: “Check Flipkart” or “Remove my staging monitor.”", true
	case "okay", "ok", "cool", "sounds good", "great", "nice", "bye", "goodbye":
		return "Sounds good! Whenever you need, I can check a public site or help manage your monitors.", true
	default:
		return "", false
	}
}

func assistantTools() []any {
	return []any{
		map[string]any{"type": "function", "function": map[string]any{"name": "search_public_sites", "description": "Search the GoMonitor public directory. For category/status requests such as 'banking sites that are down', pass a short name/category query (such as 'bank') and status 'DOWN'. Only use this for the shared public directory, never the user's monitors.", "parameters": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string", "description": "A short site name or category, such as India Post, Flipkart, or bank"}, "status": map[string]any{"type": "string", "enum": []string{"UP", "DOWN", "PENDING"}}}, "required": []string{"query"}, "additionalProperties": false}}},
		map[string]any{"type": "function", "function": map[string]any{"name": "prepare_add_monitor", "description": "Prepare a new personal website/API monitor. This does not create it; the user must confirm the proposed settings in GoMonitor.", "parameters": map[string]any{"type": "object", "properties": map[string]any{"name": map[string]any{"type": "string"}, "url": map[string]any{"type": "string"}, "intervalSeconds": map[string]any{"type": "integer", "enum": []int{30, 60, 300, 900, 3600}}, "timeoutSeconds": map[string]any{"type": "integer", "enum": []int{5, 10, 20, 30}}, "expectedStatusCodes": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}}, "required": []string{"name", "url", "intervalSeconds", "timeoutSeconds"}, "additionalProperties": false}}},
		map[string]any{"type": "function", "function": map[string]any{"name": "prepare_remove_monitor", "description": "Find a personal monitor by its name or URL and prepare its removal. Never remove it without the user's explicit confirmation in the UI.", "parameters": map[string]any{"type": "object", "properties": map[string]any{"query": map[string]any{"type": "string", "description": "A monitor name or URL from the user's dashboard"}}, "required": []string{"query"}, "additionalProperties": false}}},
	}
}

func (c Config) groqCompletion(ctx context.Context, apiKey string, messages []groqMessage, tools []any) (groqResponse, error) {
	var output groqResponse
	payload := map[string]any{"model": env("GROQ_MODEL", "openai/gpt-oss-20b"), "messages": messages, "tools": tools, "tool_choice": "auto", "temperature": 0.1, "max_tokens": 500}
	encoded, err := json.Marshal(payload)
	if err != nil {
		return output, err
	}
	requestCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(requestCtx, http.MethodPost, "https://api.groq.com/openai/v1/chat/completions", strings.NewReader(string(encoded)))
	if err != nil {
		return output, err
	}
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return output, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return output, fmt.Errorf("Groq returned HTTP %d", resp.StatusCode)
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&output); err != nil || len(output.Choices) == 0 {
		return output, errors.New("invalid Groq response")
	}
	return output, nil
}

func (c Config) executeAssistantTool(ctx context.Context, userID string, call groqToolCall) (any, *assistantPendingAction, error) {
	switch call.Function.Name {
	case "search_public_sites":
		var args struct {
			Query  string `json:"query"`
			Status string `json:"status"`
		}
		if err := decodeToolArgs(call.Function.Arguments, &args); err != nil || strings.TrimSpace(args.Query) == "" || len(args.Query) > 100 {
			return nil, nil, errors.New("provide a public site name or domain")
		}
		query := normalizePublicQuery(args.Query)
		status := strings.ToUpper(strings.TrimSpace(args.Status))
		if status != "UP" && status != "DOWN" && status != "PENDING" {
			status = ""
		}
		rows, err := c.DB.Query(ctx, `SELECT name,url,category,current_status,last_checked_at,last_response_ms FROM public_services WHERE enabled AND ($1='' OR category ILIKE $2 OR name ILIKE $2 OR url ILIKE $2) AND ($3='' OR current_status=$3) ORDER BY name LIMIT 8`, query, "%"+query+"%", status)
		if err != nil {
			return nil, nil, errors.New("could not search public sites")
		}
		defer rows.Close()
		results := []assistantSiteResult{}
		for rows.Next() {
			var result assistantSiteResult
			if err = rows.Scan(&result.Name, &result.URL, &result.Category, &result.Status, &result.LastCheckedAt, &result.ResponseTimeMS); err != nil {
				return nil, nil, errors.New("could not read public site status")
			}
			results = append(results, result)
		}
		if err = rows.Err(); err != nil {
			return nil, nil, err
		}
		if len(results) == 0 && status != "" {
			fallback, queryErr := c.DB.Query(ctx, `SELECT name,url,category,current_status,last_checked_at,last_response_ms FROM public_services WHERE enabled AND ($1='' OR category ILIKE $2 OR name ILIKE $2 OR url ILIKE $2) ORDER BY name LIMIT 8`, query, "%"+query+"%")
			if queryErr != nil {
				return nil, nil, errors.New("could not search public sites")
			}
			defer fallback.Close()
			for fallback.Next() {
				var result assistantSiteResult
				if queryErr = fallback.Scan(&result.Name, &result.URL, &result.Category, &result.Status, &result.LastCheckedAt, &result.ResponseTimeMS); queryErr != nil {
					return nil, nil, errors.New("could not read public site status")
				}
				results = append(results, result)
			}
			if queryErr = fallback.Err(); queryErr != nil {
				return nil, nil, queryErr
			}
		}
		return assistantSiteSearch{Results: results, RequestedStatus: status}, nil, nil
	case "prepare_add_monitor":
		var args pendingMonitor
		if err := decodeToolArgs(call.Function.Arguments, &args); err != nil {
			return nil, nil, errors.New("monitor settings were invalid")
		}
		input := monitorInput{Name: args.Name, URL: args.URL, Interval: args.Interval, Timeout: args.Timeout, Expected: args.Expected, Keyword: ""}
		if len(input.Name) > 80 || len(input.URL) > 2048 || validate(&input) != "" {
			return nil, nil, errors.New("monitor name, URL, interval, or expected response is invalid")
		}
		return nil, &assistantPendingAction{Type: "add_monitor", Monitor: &pendingMonitor{Name: strings.TrimSpace(input.Name), URL: input.URL, Interval: input.Interval, Timeout: input.Timeout, Expected: input.Expected}}, nil
	case "prepare_remove_monitor":
		var args struct {
			Query string `json:"query"`
		}
		if err := decodeToolArgs(call.Function.Arguments, &args); err != nil || strings.TrimSpace(args.Query) == "" || len(args.Query) > 200 {
			return nil, nil, errors.New("provide a monitor name or URL")
		}
		rows, err := c.DB.Query(ctx, `SELECT id::text,name,url FROM monitors WHERE user_id=$1 AND (name ILIKE $2 OR url ILIKE $2) ORDER BY name LIMIT 6`, userID, "%"+strings.TrimSpace(args.Query)+"%")
		if err != nil {
			return nil, nil, errors.New("could not search your monitors")
		}
		defer rows.Close()
		matches := []pendingDelete{}
		for rows.Next() {
			var item pendingDelete
			if err = rows.Scan(&item.MonitorID, &item.Name, &item.URL); err != nil {
				return nil, nil, errors.New("could not read your monitors")
			}
			matches = append(matches, item)
		}
		if err = rows.Err(); err != nil {
			return nil, nil, errors.New("could not read your monitors")
		}
		if len(matches) == 0 {
			return map[string]any{"message": "No personal monitor matched that name or URL."}, nil, nil
		}
		if len(matches) > 1 {
			return map[string]any{"message": "More than one monitor matched. Ask the user to identify one.", "matches": matches}, nil, nil
		}
		return nil, &assistantPendingAction{Type: "remove_monitor", Delete: &matches[0]}, nil
	default:
		return nil, nil, errors.New("this GoMonitor action is not available")
	}
}

func decodeToolArgs(raw string, out any) error {
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(out); err != nil {
		return err
	}
	var trailing any
	if err := dec.Decode(&trailing); err != io.EOF {
		return errors.New("unexpected trailing data")
	}
	return nil
}

func (c Config) confirmAssistantMonitor(w http.ResponseWriter, r *http.Request) {
	var pending pendingMonitor
	if body(r, &pending) != nil {
		write(w, http.StatusBadRequest, map[string]string{"error": "invalid monitor proposal"})
		return
	}
	input := monitorInput{Name: pending.Name, URL: pending.URL, Interval: pending.Interval, Timeout: pending.Timeout, Expected: pending.Expected}
	if len(input.Name) > 80 || len(input.URL) > 2048 || validate(&input) != "" {
		write(w, http.StatusBadRequest, map[string]string{"error": "monitor settings are invalid"})
		return
	}
	enabled := true
	raw, _ := json.Marshal(input.Expected)
	var id string
	err := c.DB.QueryRow(r.Context(), `INSERT INTO monitors(user_id,name,url,interval_seconds,timeout_seconds,expected_status_codes,expected_keyword,enabled,next_check_at) VALUES($1,$2,$3,$4,$5,$6,NULL,$7,now()) RETURNING id::text`, uid(r), strings.TrimSpace(input.Name), input.URL, input.Interval, input.Timeout, raw, enabled).Scan(&id)
	if err != nil {
		write(w, http.StatusInternalServerError, map[string]string{"error": "could not create monitor"})
		return
	}
	write(w, http.StatusCreated, map[string]any{"message": "Monitor added to your dashboard.", "id": id})
}

func (c Config) confirmAssistantDelete(w http.ResponseWriter, r *http.Request) {
	var request struct {
		MonitorID string `json:"monitorId"`
	}
	if body(r, &request) != nil || strings.TrimSpace(request.MonitorID) == "" {
		write(w, http.StatusBadRequest, map[string]string{"error": "invalid monitor removal request"})
		return
	}
	tag, err := c.DB.Exec(r.Context(), `DELETE FROM monitors WHERE id=$1 AND user_id=$2`, request.MonitorID, uid(r))
	if err != nil {
		write(w, http.StatusInternalServerError, map[string]string{"error": "could not remove monitor"})
		return
	}
	if tag.RowsAffected() == 0 {
		write(w, http.StatusNotFound, map[string]string{"error": "monitor not found"})
		return
	}
	write(w, http.StatusOK, map[string]string{"message": "Monitor removed from your dashboard."})
}
