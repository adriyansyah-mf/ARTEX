package server

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/Autumn-27/artex/db"
)

// maxKnowledgeRequestBytes leaves room for a full-size entry (64k runes of
// multi-byte text) plus JSON escaping.
const maxKnowledgeRequestBytes = 1 << 20

// knowledgeEntryRequest uses pointers so PATCH can tell omitted fields from
// explicit values; create treats a missing enabled as true.
type knowledgeEntryRequest struct {
	Title     *string   `json:"title"`
	Content   *string   `json:"content"`
	Tags      *[]string `json:"tags"`
	Enabled   *bool     `json:"enabled"`
	SourceURL *string   `json:"source_url"`
}

func decodeKnowledgeRequest(w http.ResponseWriter, r *http.Request, req *knowledgeEntryRequest) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxKnowledgeRequestBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			writeErr(w, http.StatusRequestEntityTooLarge, "request body too large")
		} else {
			writeErr(w, http.StatusBadRequest, err.Error())
		}
		return false
	}
	if err := json.Unmarshal(body, req); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return false
	}
	return true
}

func writeKnowledgeErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrKnowledgeInvalid):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrKnowledgeTitleConflict):
		writeErr(w, http.StatusConflict, "an entry with this title already exists")
	case errors.Is(err, db.ErrKnowledgeNotFound):
		writeErr(w, http.StatusNotFound, "knowledge base entry not found")
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func (s *Server) pgListKnowledgeEntries(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	entries, err := pg.ListKnowledgeEntries()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"entries": entries})
}

func (s *Server) pgCreateKnowledgeEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req knowledgeEntryRequest
	if !decodeKnowledgeRequest(w, r, &req) {
		return
	}
	in := db.KnowledgeEntryInput{
		Title:     stringValue(req.Title),
		Content:   stringValue(req.Content),
		Enabled:   req.Enabled == nil || *req.Enabled,
		SourceURL: stringValue(req.SourceURL),
	}
	if req.Tags != nil {
		in.Tags = *req.Tags
	}
	entry, err := pg.CreateKnowledgeEntry(in)
	if err != nil {
		writeKnowledgeErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, entry)
}

func (s *Server) pgUpdateKnowledgeEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad knowledge base entry id")
		return
	}
	var req knowledgeEntryRequest
	if !decodeKnowledgeRequest(w, r, &req) {
		return
	}
	entry, err := pg.PatchKnowledgeEntry(id, db.KnowledgeEntryPatch{
		Title: req.Title, Content: req.Content, Tags: req.Tags, Enabled: req.Enabled, SourceURL: req.SourceURL,
	})
	if err != nil {
		writeKnowledgeErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, entry)
}

func (s *Server) pgDeleteKnowledgeEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad knowledge base entry id")
		return
	}
	deleted, err := pg.DeleteKnowledgeEntry(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "knowledge base entry not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": id})
}
