package desecio

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const baseURL = "https://desec.io/api/v1"

// Client is the main deSEC API client
type Client struct {
	apiKey     string
	httpClient *http.Client
	maxRetries int
}

// New creates a new deSEC API client
func New(apiKey string) *Client {
	return &Client{
		apiKey: apiKey,
		httpClient: &http.Client{
			Timeout: 60 * time.Second,
		},
		maxRetries: 10,
	}
}

// doRequest executes an HTTP request with retry logic for rate limiting
func (c *Client) doRequest(req *http.Request) (*http.Response, error) {
	var lastErr error

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			if req.Body != nil {
				body, err := io.ReadAll(req.Body)
				if err != nil {
					return nil, fmt.Errorf("failed to read request body for retry: %w", err)
				}
				req.Body = io.NopCloser(bytes.NewBuffer(body))
			}

			time.Sleep(time.Duration(attempt) * time.Second)
		}

		resp, err := c.httpClient.Do(req)
		if err != nil {
			lastErr = err
			continue
		}

		if resp.StatusCode != 429 && resp.StatusCode != 400 {
			return resp, nil
		}

		body, _ := io.ReadAll(resp.Body)
		bodyStr := string(body)

		// Check if this is a rate limit response (JSON or HTML)
		isRateLimited := resp.StatusCode == 429 ||
			strings.Contains(bodyStr, "throttled") ||
			strings.Contains(bodyStr, "400 Bad Request")

		if !isRateLimited {
			resp.Body = io.NopCloser(bytes.NewBuffer(body))
			return resp, nil
		}

		resp.Body.Close()

		waitSeconds := 5
		if strings.Contains(bodyStr, "available in") {
			parts := strings.Split(bodyStr, "available in ")
			if len(parts) > 1 {
				numStr := strings.Split(parts[1], " ")[0]
				if seconds, err := strconv.Atoi(numStr); err == nil {
					if seconds > 60 {
						waitSeconds = 60
					} else {
						waitSeconds = seconds + 1
					}
				}
			}
		}

		time.Sleep(time.Duration(waitSeconds) * time.Second)
		lastErr = fmt.Errorf("rate limited")
	}

	return nil, lastErr
}

// Domains retrieves all domains for the authenticated user
func (c *Client) Domains() ([]Domain, error) {
	req, err := http.NewRequest("GET", baseURL+"/domains/", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+c.apiKey)

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(body))
	}

	var domains []Domain
	if err := json.NewDecoder(resp.Body).Decode(&domains); err != nil {
		return nil, err
	}

	// Attach client to each domain for chained calls
	for i := range domains {
		domains[i].client = c
	}

	return domains, nil
}

// CreateDomain creates a new DNS zone
func (c *Client) CreateDomain(name string) (*Domain, error) {
	payload := map[string]string{"name": name}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", baseURL+"/domains/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+c.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var domain Domain
	if err := json.NewDecoder(resp.Body).Decode(&domain); err != nil {
		return nil, err
	}

	domain.client = c
	return &domain, nil
}

// Domain represents a DNS zone
type Domain struct {
	client     *Client
	Name       string `json:"name"`
	Created    string `json:"created,omitempty"`
	Published  string `json:"published,omitempty"`
	Touched    string `json:"touched,omitempty"`
	MinimumTTL int    `json:"minimum_ttl,omitempty"`
}

// Records retrieves all DNS records for this domain
func (d *Domain) Records() ([]Record, error) {
	req, err := http.NewRequest("GET", baseURL+"/domains/"+d.Name+"/rrsets/", nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(body))
	}

	var records []Record
	if err := json.NewDecoder(resp.Body).Decode(&records); err != nil {
		return nil, err
	}

	return records, nil
}

// SyncRecords fetches all existing records, merges the provided changes,
// and atomically replaces the entire zone via PUT.
// This avoids conflicts and handles creates/updates/deletes in one call.
// To delete a record, pass a RecordInput with Contents set to nil.
func (d *Domain) SyncRecords(changes []RecordInput) ([]Record, error) {
	return d.syncRecordsInternal(changes, 3)
}

func (d *Domain) syncRecordsInternal(changes []RecordInput, retries int) ([]Record, error) {
	existing, err := d.Records()
	if err != nil {
		return nil, err
	}

	type recordKey struct {
		Subname string
		Type    string
	}
	existingMap := make(map[recordKey]Record)
	for _, r := range existing {
		existingMap[recordKey{r.Subname, r.Type}] = r
	}

	for _, change := range changes {
		key := recordKey{change.Subname, change.Type}
		if change.Contents == nil {
			delete(existingMap, key)
		} else {
			existingMap[key] = Record{
				Subname: change.Subname,
				Type:    change.Type,
				TTL:     change.TTL,
				Records: change.Contents,
			}
		}
	}

	payload := make([]Record, 0, len(existingMap))
	for _, r := range existingMap {
		payload = append(payload, r)
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("PUT", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var result []Record
		if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
			return nil, err
		}
		return result, nil
	}

	respBody, _ := io.ReadAll(resp.Body)

	// On conflict (400 with uniqueness errors), re-fetch and retry
	if retries > 0 && resp.StatusCode == http.StatusBadRequest {
		return d.syncRecordsInternal(changes, retries-1)
	}

	return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
}

// CreateRecord creates a new DNS record for this domain
func (d *Domain) CreateRecord(subname string, recordType string, ttl int, contents []string) (*Record, error) {
	payload := map[string]interface{}{
		"subname": subname,
		"type":    recordType,
		"ttl":     ttl,
		"records": contents,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var record Record
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return nil, err
	}

	return &record, nil
}

// Record represents a DNS record set
type Record struct {
	Domain  string   `json:"domain"`
	Subname string   `json:"subname"`
	Type    string   `json:"type"`
	TTL     int      `json:"ttl"`
	Records []string `json:"records"`
	Created string   `json:"created,omitempty"`
	Touched string   `json:"touched,omitempty"`
	Name    string   `json:"name,omitempty"`
}

// GetRecord retrieves a specific RRset by subname and type
func (d *Domain) GetRecord(subname string, recordType string) (*Record, error) {
	url := baseURL + "/domains/" + d.Name + "/rrsets/" + subname + ".../" + recordType + "/"
	req, err := http.NewRequest("GET", url, nil)
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(body))
	}

	var record Record
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return nil, err
	}

	return &record, nil
}

// UpdateRecord updates an existing RRset using PATCH
func (d *Domain) UpdateRecord(subname string, recordType string, ttl int, contents []string) (*Record, error) {
	payload := map[string]interface{}{
		"ttl":     ttl,
		"records": contents,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	url := baseURL + "/domains/" + d.Name + "/rrsets/" + subname + ".../" + recordType + "/"
	req, err := http.NewRequest("PATCH", url, bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var record Record
	if err := json.NewDecoder(resp.Body).Decode(&record); err != nil {
		return nil, err
	}

	return &record, nil
}

// DeleteRecord deletes an RRset
func (d *Domain) DeleteRecord(subname string, recordType string) error {
	url := baseURL + "/domains/" + d.Name + "/rrsets/" + subname + ".../" + recordType + "/"
	req, err := http.NewRequest("DELETE", url, nil)
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)

	resp, err := d.client.doRequest(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusNoContent {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	return nil
}

// BulkCreateRecords creates multiple new RRsets atomically (POST).
// Fails if any RRset already exists. All fields required.
func (d *Domain) BulkCreateRecords(records []RecordInput) ([]Record, error) {
	payload := make([]map[string]interface{}, len(records))
	for i, r := range records {
		payload[i] = map[string]interface{}{
			"subname": r.Subname,
			"type":    r.Type,
			"ttl":     r.TTL,
			"records": r.Contents,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("POST", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var created []Record
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		return nil, err
	}

	return created, nil
}

// BulkUpsertRecords creates or updates multiple RRsets atomically (PUT).
// All fields required for each RRset.
func (d *Domain) BulkUpsertRecords(records []RecordInput) ([]Record, error) {
	payload := make([]map[string]interface{}, len(records))
	for i, r := range records {
		payload[i] = map[string]interface{}{
			"subname": r.Subname,
			"type":    r.Type,
			"ttl":     r.TTL,
			"records": r.Contents,
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("PUT", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var updated []Record
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		return nil, err
	}

	return updated, nil
}

// BulkPatchRecords partially updates multiple RRsets atomically (PATCH).
// Only subname and type required. Set records to [] to delete.
func (d *Domain) BulkPatchRecords(records []RecordInput) ([]Record, error) {
	payload := make([]map[string]interface{}, len(records))
	for i, r := range records {
		entry := map[string]interface{}{
			"subname": r.Subname,
			"type":    r.Type,
		}
		if r.TTL > 0 {
			entry["ttl"] = r.TTL
		}
		if r.Contents != nil {
			entry["records"] = r.Contents
		}
		payload[i] = entry
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}

	req, err := http.NewRequest("PATCH", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return nil, err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	var updated []Record
	if err := json.NewDecoder(resp.Body).Decode(&updated); err != nil {
		return nil, err
	}

	return updated, nil
}

// BulkDeleteRecords deletes multiple RRsets atomically via PATCH with empty records.
func (d *Domain) BulkDeleteRecords(records []RecordRef) error {
	payload := make([]map[string]interface{}, len(records))
	for i, r := range records {
		payload[i] = map[string]interface{}{
			"subname": r.Subname,
			"type":    r.Type,
			"records": []string{},
		}
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}

	req, err := http.NewRequest("PATCH", baseURL+"/domains/"+d.Name+"/rrsets/", bytes.NewBuffer(body))
	if err != nil {
		return err
	}

	req.Header.Set("Authorization", "Token "+d.client.apiKey)
	req.Header.Set("Content-Type", "application/json")

	resp, err := d.client.doRequest(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		respBody, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("API error: %s - %s", resp.Status, string(respBody))
	}

	return nil
}

// RecordInput is used for creating records
type RecordInput struct {
	Subname  string
	Type     string
	TTL      int
	Contents []string
}

// RecordRef is used for referencing existing records
type RecordRef struct {
	Subname string
	Type    string
}

// TxOp represents a single operation in a transaction
type TxOp struct {
	Subname  string
	Type     string
	TTL      int
	Contents []string
	Op       string // "create", "update", "delete"
}

// TransactionResult holds the result of a committed transaction
type TransactionResult struct {
	Created []Record
	Updated []Record
	Deleted []RecordRef
}

// Transaction provides atomic batch operations on a domain
type Transaction struct {
	domain *Domain
	ops    []TxOp
}

// Transaction starts a new transaction on the domain
func (d *Domain) Transaction() *Transaction {
	return &Transaction{domain: d}
}

// Create queues a record creation
func (tx *Transaction) Create(subname string, recordType string, ttl int, contents []string) {
	tx.ops = append(tx.ops, TxOp{
		Subname:  subname,
		Type:     recordType,
		TTL:      ttl,
		Contents: contents,
		Op:       "create",
	})
}

// Update queues a record update
func (tx *Transaction) Update(subname string, recordType string, ttl int, contents []string) {
	tx.ops = append(tx.ops, TxOp{
		Subname:  subname,
		Type:     recordType,
		TTL:      ttl,
		Contents: contents,
		Op:       "update",
	})
}

// Delete queues a record deletion
func (tx *Transaction) Delete(subname string, recordType string) {
	tx.ops = append(tx.ops, TxOp{
		Subname: subname,
		Type:    recordType,
		Op:      "delete",
	})
}

// Len returns the number of queued operations
func (tx *Transaction) Len() int {
	return len(tx.ops)
}

// Commit executes all queued operations atomically using SyncRecords.
// If a conflict occurs, it re-fetches and retries automatically.
func (tx *Transaction) Commit() (*TransactionResult, error) {
	if len(tx.ops) == 0 {
		return &TransactionResult{}, nil
	}

	var changes []RecordInput
	for _, op := range tx.ops {
		switch op.Op {
		case "create", "update":
			changes = append(changes, RecordInput{
				Subname:  op.Subname,
				Type:     op.Type,
				TTL:      op.TTL,
				Contents: op.Contents,
			})
		case "delete":
			changes = append(changes, RecordInput{
				Subname:  op.Subname,
				Type:     op.Type,
				Contents: nil,
			})
		}
	}

	result, err := tx.domain.SyncRecords(changes)
	if err != nil {
		return nil, err
	}

	txResult := &TransactionResult{}
	for _, op := range tx.ops {
		switch op.Op {
		case "create":
			for _, r := range result {
				if r.Subname == op.Subname && r.Type == op.Type {
					txResult.Created = append(txResult.Created, r)
					break
				}
			}
		case "update":
			for _, r := range result {
				if r.Subname == op.Subname && r.Type == op.Type {
					txResult.Updated = append(txResult.Updated, r)
					break
				}
			}
		case "delete":
			txResult.Deleted = append(txResult.Deleted, RecordRef{Subname: op.Subname, Type: op.Type})
		}
	}

	return txResult, nil
}
