package api

import (
	"encoding/json"
	"io"
	"net/http"
	"regexp"
	"time"
)

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

var previewClient = &http.Client{Timeout: 10 * time.Second}

type previewReq struct {
	URL string `json:"url"`
}

type previewResp struct {
	Title   string `json:"title"`
	Snippet string `json:"snippet"`
}

// preview fetches a link pasted into a note and returns its title and the start of the page.
func (s *Server) preview(w http.ResponseWriter, r *http.Request) {
	var req previewReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req); err != nil || req.URL == "" {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	resp, err := previewClient.Get(req.URL)
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	page, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		http.Error(w, "fetch failed", http.StatusBadGateway)
		return
	}
	out := previewResp{Snippet: string(page[:min(len(page), 2048)])}
	if m := titleRe.FindSubmatch(page); m != nil {
		out.Title = string(m[1])
	}
	writeJSON(w, out)
}
