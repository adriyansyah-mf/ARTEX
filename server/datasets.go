package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/datasets"
	"github.com/Autumn-27/artex/db"
)

// Security datasets (AI & Tools > Datasets), searched by the agents through
// dataset_search. Datasets are imported from HuggingFace (a catalog recipe or
// a pasted AIRecon meta.json) in the background, or from an uploaded JSONL
// file; the operator also writes and reviews entries, including the lessons
// agents record with dataset_write. Nothing is downloaded until the operator
// asks. ARTEX_HF_TOKEN, when set, is sent to HuggingFace for gated datasets.
const (
	maxDatasetUploadBytes    = 512 << 20
	datasetProgressInterval  = 2 * time.Second
	maxDatasetReviewBatch    = 500
	datasetImportBatchRows   = 500
	maxDatasetSpecBodyBytes  = 256 << 10
	maxDatasetEntryBodyBytes = 256 << 10
)

// datasetImports tracks the running HuggingFace import (one at a time, to
// stay within the dataset viewer's rate limits).
type datasetImportJobs struct {
	mu      sync.Mutex
	running int64 // dataset id, 0 when idle
	cancel  context.CancelFunc
}

var datasetImports datasetImportJobs

// datasetHFClient is replaced in tests.
var datasetHFClient = func() datasets.HFClient {
	return datasets.HFClient{Token: strings.TrimSpace(os.Getenv("ARTEX_HF_TOKEN"))}
}

func writeDatasetErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, db.ErrDatasetInvalid), errors.Is(err, datasets.ErrInvalidSpec):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, db.ErrDatasetConflict):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, db.ErrDatasetNotFound):
		writeErr(w, http.StatusNotFound, err.Error())
	case errors.Is(err, db.ErrDatasetForbidden):
		writeErr(w, http.StatusForbidden, err.Error())
	default:
		writeErr(w, http.StatusInternalServerError, err.Error())
	}
}

func decodeDatasetJSON(w http.ResponseWriter, r *http.Request, limit int64, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, limit)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return false
	}
	return true
}

// resetStaleDatasetImports fails imports a restart interrupted.
func (s *Server) resetStaleDatasetImports() {
	if pg := s.m.pg; pg != nil {
		if err := pg.ResetStaleDatasetImports(); err != nil {
			log.Printf("[datasets] reset stale imports: %v", err)
		}
	}
}

// GET /api/datasets: the datasets and the import catalog.
func (s *Server) getDatasets(w http.ResponseWriter, _ *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	list, err := pg.ListDatasets()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	installed := map[string]bool{}
	for _, d := range list {
		installed[d.Slug] = true
	}
	type catalogView struct {
		datasets.CatalogItem
		Installed bool `json:"installed"`
	}
	catalog := []catalogView{}
	for _, it := range datasets.Catalog() {
		catalog = append(catalog, catalogView{CatalogItem: it, Installed: installed[it.Slug()]})
	}
	datasetImports.mu.Lock()
	running := datasetImports.running
	datasetImports.mu.Unlock()
	writeJSON(w, http.StatusOK, map[string]any{
		"datasets":       list,
		"catalog":        catalog,
		"running_import": running,
		"hf_token_set":   strings.TrimSpace(os.Getenv("ARTEX_HF_TOKEN")) != "",
		"hf_endpoint":    datasets.HFEndpoint(),
	})
}

type datasetRequest struct {
	Slug        string          `json:"slug"`
	Name        *string         `json:"name"`
	Description *string         `json:"description"`
	Category    *string         `json:"category"`
	License     *string         `json:"license"`
	SourceURL   *string         `json:"source_url"`
	Enabled     *bool           `json:"enabled"`
	Spec        json.RawMessage `json:"spec"`
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

// POST /api/datasets: create an empty dataset to fill by hand or by upload.
func (s *Server) postDataset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req datasetRequest
	if !decodeDatasetJSON(w, r, maxDatasetSpecBodyBytes, &req) {
		return
	}
	enabled := true
	if req.Enabled != nil {
		enabled = *req.Enabled
	}
	slug := req.Slug
	if strings.TrimSpace(slug) == "" {
		slug = (&datasets.Spec{Name: deref(req.Name)}).Slug()
	}
	ds, err := pg.CreateDataset(db.DatasetInput{
		Slug: slug, Name: deref(req.Name), Description: deref(req.Description), Category: deref(req.Category),
		License: deref(req.License), SourceURL: deref(req.SourceURL), Kind: db.DatasetKindManual, Spec: req.Spec, Enabled: enabled,
	})
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, ds)
}

// PATCH /api/datasets/{id}
func (s *Server) patchDataset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	var req datasetRequest
	if !decodeDatasetJSON(w, r, maxDatasetSpecBodyBytes, &req) {
		return
	}
	if len(req.Spec) > 0 {
		if _, err := datasets.ParseSpec(req.Spec); err != nil {
			writeDatasetErr(w, err)
			return
		}
	}
	ds, err := pg.PatchDataset(id, db.DatasetPatch{
		Name: req.Name, Description: req.Description, Category: req.Category, License: req.License,
		SourceURL: req.SourceURL, Enabled: req.Enabled, Spec: req.Spec,
	})
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, ds)
}

// DELETE /api/datasets/{id}
func (s *Server) deleteDataset(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	datasetImports.mu.Lock()
	if datasetImports.running == id {
		datasetImports.mu.Unlock()
		writeErr(w, http.StatusConflict, "an import of this dataset is running; cancel it first")
		return
	}
	datasetImports.mu.Unlock()
	deleted, err := pg.DeleteDataset(id)
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "dataset not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// POST /api/datasets/import-hf: create a dataset from a catalog recipe
// ({"catalog_id"}) or a meta.json spec ({"spec"}) and import it in the
// background. {"max_rows"} overrides the row limit; {"slug"} the slug.
func (s *Server) postDatasetImportHF(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		CatalogID string          `json:"catalog_id"`
		Spec      json.RawMessage `json:"spec"`
		Slug      string          `json:"slug"`
		MaxRows   int             `json:"max_rows"`
	}
	if !decodeDatasetJSON(w, r, maxDatasetSpecBodyBytes, &req) {
		return
	}
	var spec *datasets.Spec
	switch {
	case req.CatalogID != "":
		if spec = datasets.CatalogSpec(req.CatalogID); spec == nil {
			writeErr(w, http.StatusBadRequest, "unknown catalog dataset "+req.CatalogID)
			return
		}
	case len(req.Spec) > 0:
		var err error
		if spec, err = datasets.ParseSpec(req.Spec); err != nil {
			writeDatasetErr(w, err)
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "catalog_id or spec is required")
		return
	}
	if spec.HFPath == "" {
		writeErr(w, http.StatusBadRequest, "the spec has no hf_path; upload a JSONL file to a dataset instead")
		return
	}
	if req.MaxRows > 0 {
		spec.MaxRows = min(req.MaxRows, datasets.HardMaxRows)
	}
	slug := req.Slug
	if strings.TrimSpace(slug) == "" {
		slug = spec.Slug()
	}
	specJSON, _ := json.Marshal(spec)
	sourceURL := spec.HFURL
	if sourceURL == "" {
		sourceURL = "https://huggingface.co/datasets/" + spec.HFPath
	}
	ds, err := pg.CreateDataset(db.DatasetInput{
		Slug: slug, Name: spec.Name, Description: spec.Description, Category: spec.Category,
		License: spec.License, SourceURL: sourceURL, Kind: db.DatasetKindImport, Spec: specJSON, Enabled: true,
	})
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	if err := s.startDatasetImport(ds.ID, spec, false); err != nil {
		_, _ = pg.DeleteDataset(ds.ID)
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	ds, _ = pg.GetDataset(ds.ID)
	writeJSON(w, http.StatusAccepted, ds)
}

// POST /api/datasets/{id}/reimport: import a HuggingFace dataset again from
// its stored spec, replacing its imported rows (operator and agent rows stay).
func (s *Server) postDatasetReimport(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	ds, err := pg.GetDataset(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ds == nil {
		writeErr(w, http.StatusNotFound, "dataset not found")
		return
	}
	spec, err := datasets.ParseSpec(ds.Spec)
	if err != nil || spec.HFPath == "" {
		writeErr(w, http.StatusBadRequest, "this dataset has no HuggingFace spec; upload a file instead")
		return
	}
	if err := s.startDatasetImport(id, spec, true); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	ds, _ = pg.GetDataset(id)
	writeJSON(w, http.StatusAccepted, ds)
}

// POST /api/datasets/{id}/cancel: stop the running import of this dataset.
func (s *Server) postDatasetCancel(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	datasetImports.mu.Lock()
	defer datasetImports.mu.Unlock()
	if datasetImports.running != id || datasetImports.cancel == nil {
		writeErr(w, http.StatusConflict, "no import of this dataset is running")
		return
	}
	datasetImports.cancel()
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": true})
}

// startDatasetImport runs a HuggingFace import in the background.
func (s *Server) startDatasetImport(id int64, spec *datasets.Spec, replace bool) error {
	pg := s.m.pg
	datasetImports.mu.Lock()
	if datasetImports.running != 0 {
		datasetImports.mu.Unlock()
		return fmt.Errorf("another dataset import is running; wait for it or cancel it")
	}
	ctx, cancel := context.WithCancel(s.ctx)
	datasetImports.running, datasetImports.cancel = id, cancel
	datasetImports.mu.Unlock()
	if err := pg.SetDatasetImportState(id, db.DatasetImportRunning, 0, ""); err != nil {
		log.Printf("[datasets] import %d state: %v", id, err)
	}
	go func() {
		defer func() {
			cancel()
			datasetImports.mu.Lock()
			datasetImports.running, datasetImports.cancel = 0, nil
			datasetImports.mu.Unlock()
		}()
		inserted, err := s.runDatasetImport(ctx, id, spec, replace)
		switch {
		case err != nil:
			msg := err.Error()
			if errors.Is(err, context.Canceled) {
				msg = "cancelled"
			}
			log.Printf("[datasets] import %s failed after %d rows: %v", spec.HFPath, inserted, err)
			_ = pg.SetDatasetImportState(id, db.DatasetImportError, inserted, msg)
		default:
			log.Printf("[datasets] imported %s: %d rows", spec.HFPath, inserted)
			_ = pg.SetDatasetImportState(id, db.DatasetImportOK, inserted, "")
		}
	}()
	return nil
}

func (s *Server) runDatasetImport(ctx context.Context, id int64, spec *datasets.Spec, replace bool) (int, error) {
	pg := s.m.pg
	if replace {
		if err := pg.ClearDatasetImportedEntries(ctx, id); err != nil {
			return 0, err
		}
	}
	inserted := 0
	lastReport := time.Now()
	sink := func(rows []db.DatasetRow) error {
		n, _, err := pg.InsertDatasetRows(ctx, id, rows)
		inserted += n
		return err
	}
	progress := func(read, total int) {
		if time.Since(lastReport) >= datasetProgressInterval {
			lastReport = time.Now()
			_ = pg.SetDatasetImportState(id, db.DatasetImportRunning, inserted, "")
		}
	}
	_, _, err := datasetHFClient().ImportHF(ctx, spec, sink, progress)
	return inserted, err
}

// POST /api/datasets/{id}/upload: import a JSONL file (or a JSON array of
// objects) sent as the raw request body. The dataset's spec fields map the
// columns; without them common names are detected (query/question/instruction,
// answer/response/output, context, messages). ?replace=1 first deletes the
// dataset's imported rows.
func (s *Server) postDatasetUpload(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	ds, err := pg.GetDataset(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if ds == nil {
		writeErr(w, http.StatusNotFound, "dataset not found")
		return
	}
	if ds.Kind == db.DatasetKindAgent {
		writeErr(w, http.StatusForbidden, "the agent lessons collection is filled by the agents and reviewed in the panel; upload to another dataset")
		return
	}
	spec := &datasets.Spec{Name: ds.Name}
	if len(ds.Spec) > 2 {
		if parsed, perr := datasets.ParseSpec(ds.Spec); perr == nil {
			spec = parsed
		}
	}
	spec.MaxRows = datasets.HardMaxRows
	datasetImports.mu.Lock()
	busy := datasetImports.running == id
	datasetImports.mu.Unlock()
	if busy {
		writeErr(w, http.StatusConflict, "an import of this dataset is running")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxDatasetUploadBytes)
	ctx := r.Context()
	if q := r.URL.Query().Get("replace"); q == "1" || q == "true" {
		if err := pg.ClearDatasetImportedEntries(ctx, id); err != nil {
			writeErr(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	inserted, dup := 0, 0
	read, skipped, err := spec.ReadRows(r.Body, datasetImportBatchRows, func(rows []db.DatasetRow) error {
		n, sk, err := pg.InsertDatasetRows(ctx, id, rows)
		inserted += n
		dup += sk
		return err
	})
	if err != nil {
		var tooLarge *http.MaxBytesError
		status := http.StatusBadRequest
		if errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		if inserted > 0 {
			_ = pg.SetDatasetImportState(id, db.DatasetImportError, inserted, err.Error())
		}
		writeErr(w, status, fmt.Sprintf("%v (%d rows imported before the error)", err, inserted))
		return
	}
	if read == 0 {
		writeErr(w, http.StatusBadRequest, "no usable row: each line needs a query and an answer (query/question/instruction/prompt and answer/response/output/completion, or messages)")
		return
	}
	_ = pg.SetDatasetImportState(id, db.DatasetImportOK, inserted, "")
	ds, _ = pg.GetDataset(id)
	writeJSON(w, http.StatusOK, map[string]any{
		"dataset": ds, "inserted": inserted, "duplicates": dup, "skipped": skipped,
	})
}

// GET /api/datasets/entries?q=&dataset_id=&status=&author=&tag=&page=&page_size=
func (s *Server) getDatasetEntries(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	page := max(queryInt(r, "page", 1), 1)
	size := min(max(queryInt(r, "page_size", 25), 1), 200)
	entries, total, err := pg.SearchDatasetEntries(db.DatasetSearch{
		Query: q.Get("q"), DatasetID: int64(queryInt(r, "dataset_id", 0)), Status: q.Get("status"),
		Author: q.Get("author"), Tag: q.Get("tag"), Limit: size, Offset: (page - 1) * size,
	})
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": entries, "total": total, "page": page, "page_size": size})
}

type datasetEntryRequest struct {
	Query   *string   `json:"query"`
	Answer  *string   `json:"answer"`
	Context *string   `json:"context"`
	Tags    *[]string `json:"tags"`
	Status  *string   `json:"status"`
}

// POST /api/datasets/{id}/entries: an operator entry.
func (s *Server) postDatasetEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset id")
		return
	}
	var req datasetEntryRequest
	if !decodeDatasetJSON(w, r, maxDatasetEntryBodyBytes, &req) {
		return
	}
	row := db.DatasetRow{Query: deref(req.Query), Answer: deref(req.Answer), Context: deref(req.Context)}
	if req.Tags != nil {
		row.Tags = *req.Tags
	}
	e, err := pg.CreateDatasetEntry(id, row)
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, e)
}

// PATCH /api/datasets/entries/{id}
func (s *Server) patchDatasetEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset entry id")
		return
	}
	var req datasetEntryRequest
	if !decodeDatasetJSON(w, r, maxDatasetEntryBodyBytes, &req) {
		return
	}
	e, err := pg.PatchDatasetEntry(id, db.DatasetEntryPatch{
		Query: req.Query, Answer: req.Answer, Context: req.Context, Tags: req.Tags, Status: req.Status,
	})
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, e)
}

// DELETE /api/datasets/entries/{id}
func (s *Server) deleteDatasetEntry(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "bad dataset entry id")
		return
	}
	deleted, err := pg.DeleteDatasetEntry(id)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if !deleted {
		writeErr(w, http.StatusNotFound, "dataset entry not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"deleted": true})
}

// POST /api/datasets/entries/review: {"ids": [...], "status": "approved"}.
func (s *Server) postDatasetReview(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		IDs    []int64 `json:"ids"`
		Status string  `json:"status"`
	}
	if !decodeDatasetJSON(w, r, 64<<10, &req) {
		return
	}
	if len(req.IDs) == 0 || len(req.IDs) > maxDatasetReviewBatch {
		writeErr(w, http.StatusBadRequest, fmt.Sprintf("ids must hold 1 to %d entry ids", maxDatasetReviewBatch))
		return
	}
	n, err := pg.SetDatasetEntriesStatus(req.IDs, req.Status)
	if err != nil {
		writeDatasetErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"updated": n})
}
