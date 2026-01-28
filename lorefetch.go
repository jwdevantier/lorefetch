// SPDX-License-Identifier: GPL-3.0-or-later
// SPDX-FileCopyrightText: 2025 Jesper Devantier <jwd@defmacro.it>

// Download mailing list threads from a public-inbox instance like lore.kernel.org
// All threads for mail matching the provided query is included.
//
// Results can be written out as a mailbox (mbox) file or into a maildir.
// In case of maildir, each mail is written to a file using the sha1 hash
// of its message-id.
// A cache is also created, marking each mail written to disk. This prevents
// Lorefetch from continuously re-adding mail which the user has deleted or moved.
package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/gob"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/cookiejar"
	"net/mail"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	baseURL   = "https://lore.kernel.org"
	userAgent = "Lorefetch/1.x (https://github.com/jwdevantier/lorefetch)"

	// Timeout for receiving response headers (not total request time)
	headerTimeoutSeconds = 60

	// Idle timeout - if no data received for this long, abort
	idleTimeoutSeconds = 60

	// Cache checkpoint interval - save progress periodically
	cacheCheckpointMessages = 500
	cacheCheckpointInterval = 60 * time.Second

	// Size of peek buffer for Anubis challenge detection
	anubisPeekSize = 4096

	cacheVersion = 2
	mailFileMode = 0644
	maildirMode  = 0755

	// Fudge factor for incremental fetches (like lei's 48 hours)
	// This handles clock skew and late-arriving messages
	fudgeSeconds = 48 * 60 * 60
)

func dbgLog(fmt string, args ...any) {
	if config.Verbose >= 1 {
		log.Printf(fmt, args...)
	}
}

type VerbosityFlag int

func (v *VerbosityFlag) String() string {
	return fmt.Sprintf("%d", *v)
}

func (v *VerbosityFlag) Set(value string) error {
	*v++
	return nil
}

func (v *VerbosityFlag) IsBoolFlag() bool {
	return true
}

type Config struct {
	Query   string
	List    string
	Maildir string
	Mbox    string
	Verbose VerbosityFlag
}

type AnubisChallenge struct {
	Challenge string `json:"challenge"`
	Rules     struct {
		Algorithm  string `json:"algorithm"`
		Difficulty int    `json:"difficulty"`
		ReportAs   int    `json:"report_as"`
	} `json:"rules"`
}

type LoreSearcher struct {
	client  *http.Client
	verbose bool
}

type MaildirCache struct {
	Version   int
	Cache     map[string]bool // sha1('msg-id') -> bool
	LastFetch int64           // Unix timestamp of last successful fetch
	LastQuery string          // Query used for last fetch (to detect changes)
}

// IdleTimeoutReader wraps an io.Reader and enforces a timeout between reads.
// Unlike http.Client.Timeout which is a total timeout, this only triggers
// if no data is received for the specified duration. This allows large
// downloads to proceed as long as data keeps flowing.
//
// Note: On timeout, the goroutine performing the underlying read may leak
// if the reader blocks indefinitely. This is acceptable for HTTP response
// bodies since closing the response body will unblock the read.
type IdleTimeoutReader struct {
	reader  io.Reader
	timeout time.Duration
}

func NewIdleTimeoutReader(r io.Reader, timeout time.Duration) *IdleTimeoutReader {
	return &IdleTimeoutReader{reader: r, timeout: timeout}
}

func (r *IdleTimeoutReader) Read(p []byte) (int, error) {
	type result struct {
		n   int
		err error
	}

	done := make(chan result, 1)
	go func() {
		n, err := r.reader.Read(p)
		done <- result{n, err}
	}()

	select {
	case res := <-done:
		return res.n, res.err
	case <-time.After(r.timeout):
		return 0, fmt.Errorf("read timeout: no data received for %v", r.timeout)
	}
}

// MboxStreamParser parses mbox format incrementally from an io.Reader.
// Instead of loading the entire mbox into memory, it yields one message
// at a time, enabling constant memory usage regardless of mbox size.
type MboxStreamParser struct {
	reader    *bufio.Reader
	msgBuf    bytes.Buffer
	inMessage bool
}

func NewMboxStreamParser(r io.Reader) *MboxStreamParser {
	return &MboxStreamParser{
		reader: bufio.NewReader(r),
	}
}

// Next returns the next message from the mbox stream.
// Returns io.EOF when no more messages are available.
// The returned byte slice is valid until the next call to Next.
func (p *MboxStreamParser) Next() ([]byte, error) {
	p.msgBuf.Reset()

	for {
		line, err := p.reader.ReadBytes('\n')
		if err != nil && err != io.EOF {
			return nil, err
		}

		if bytes.HasPrefix(line, []byte("From ")) {
			if p.inMessage && p.msgBuf.Len() > 0 {
				return p.msgBuf.Bytes(), nil
			}
			p.inMessage = true
			continue
		}

		if err == io.EOF {
			if p.msgBuf.Len() > 0 {
				return p.msgBuf.Bytes(), nil
			}
			return nil, io.EOF
		}

		p.msgBuf.Write(line)
	}
}

func NewMaildirCache() *MaildirCache {
	return &MaildirCache{
		Version: cacheVersion,
		Cache:   make(map[string]bool),
	}
}

// CanDoIncrementalFetch determines whether to do incremental or full fetch.
// Returns the timestamp to use for dt: constraint, or 0 if full fetch needed.
//
// Decision logic:
//   - Case 1: No cache file exists (c == nil)
//     First fetch to this maildir. Do full query, save timestamp after.
//   - Case 2: Cache exists but no timestamp (LastFetch == 0)
//     Old cache format or never completed. Do full query, save timestamp after.
//   - Case 3: Cache exists with timestamp but query changed
//     User modified query. Do full query with new query, save after.
//   - Case 4: Cache exists with matching timestamp and query
//     Normal incremental. Add dt: constraint, save updated timestamp after.
func (c *MaildirCache) CanDoIncrementalFetch(currentQuery string) int64 {
	// Case 1 & 2: No cache or no timestamp - full fetch
	if c == nil || c.LastFetch == 0 {
		return 0
	}
	// Case 3: Query changed - full fetch
	if c.LastQuery != currentQuery {
		dbgLog("query changed, doing full fetch")
		dbgLog("  old: %s", c.LastQuery)
		dbgLog("  new: %s", currentQuery)
		return 0
	}
	// Case 4: Incremental fetch - apply 48h fudge factor
	since := c.LastFetch - fudgeSeconds
	if since < 0 {
		since = 0
	}
	return since
}

// UpdateFetchTime updates the last fetch timestamp and query
func (c *MaildirCache) UpdateFetchTime(query string) {
	c.LastFetch = time.Now().Unix()
	c.LastQuery = query
}

// buildIncrementalQuery adds a dt: (date-time) constraint to the query for incremental fetches
// sinceTimestamp is a Unix timestamp; if 0, returns the original query unchanged
// Uses dt: format like lei does, since rt: with numeric timestamps isn't widely supported
func buildIncrementalQuery(query string, sinceTimestamp int64) string {
	if sinceTimestamp == 0 {
		return query
	}

	// Format: dt:YYYYMMDDHHMMSS..
	// Using dt: (date-time) like lei does - rt: with numeric format not widely supported
	t := time.Unix(sinceTimestamp, 0).UTC()
	dtConstraint := fmt.Sprintf("dt:%s..", t.Format("20060102150405"))

	// Add dt: constraint to the query (don't replace rt: - it may use relative format)
	// Wrap original query in parentheses and AND with time constraint
	return fmt.Sprintf("(%s) AND %s", query, dtConstraint)
}

func (c *MaildirCache) Exists(msgIdHash string) bool {
	return c.Cache[msgIdHash]
}

func (c *MaildirCache) Add(msgIdHash string) {
	c.Cache[msgIdHash] = true
}

func NewLoreSearcher(verbose bool) *LoreSearcher {
	jar, _ := cookiejar.New(nil)

	// Use a transport with header timeout instead of total request timeout.
	// This allows large downloads to proceed as long as headers arrive
	// promptly. The actual body reading is protected by IdleTimeoutReader.
	transport := &http.Transport{
		ResponseHeaderTimeout: headerTimeoutSeconds * time.Second,
	}

	return &LoreSearcher{
		client: &http.Client{
			Transport: transport,
			Jar:       jar,
			// No Timeout - we use IdleTimeoutReader for body reads
		},
		verbose: verbose,
	}
}

func (ls *LoreSearcher) log(format string, args ...interface{}) {
	if ls.verbose {
		log.Printf(format, args...)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func (ls *LoreSearcher) solveAnubisChallenge(challenge string, difficulty int) (string, int, error) {
	ls.log("Solving Anubis challenge: %s (difficulty %d)", challenge, difficulty)

	nonce := 0
	for {
		input := challenge + strconv.Itoa(nonce)
		hash := sha256.Sum256([]byte(input))
		hashStr := hex.EncodeToString(hash[:])

		// Check if first N hex characters are zeros (difficulty level)
		if strings.HasPrefix(hashStr, strings.Repeat("0", difficulty)) {
			ls.log("Found solution: hash=%s, nonce=%d", hashStr, nonce)
			return hashStr, nonce, nil
		}

		nonce++
		if nonce%10000 == 0 {
			ls.log("Tried %d nonces...", nonce)
		}
	}
}

func (ls *LoreSearcher) handleAnubisChallengeFromResponse(body, originalURL string) error {
	// Extract challenge data from script tags
	challengeRe := regexp.MustCompile(`<script id="anubis_challenge" type="application/json">([^<]+)</script>`)
	match := challengeRe.FindStringSubmatch(body)
	if len(match) < 2 {
		// Debug: let's see what we have
		ls.log("Response body (first 500 chars): %s", body[:min(500, len(body))])
		return fmt.Errorf("could not extract Anubis challenge data")
	}

	// Parse the challenge (simplified - just extract the parts we need)
	challengeData := match[1]
	challengeRe2 := regexp.MustCompile(`"challenge":"([^"]+)"`)
	difficultyRe := regexp.MustCompile(`"difficulty":(\d+)`)

	challengeMatch := challengeRe2.FindStringSubmatch(challengeData)
	difficultyMatch := difficultyRe.FindStringSubmatch(challengeData)

	if len(challengeMatch) < 2 || len(difficultyMatch) < 2 {
		ls.log("Challenge data: %s", challengeData)
		return fmt.Errorf("could not parse challenge parameters")
	}

	challenge := challengeMatch[1]
	difficulty, err := strconv.Atoi(difficultyMatch[1])
	if err != nil {
		return fmt.Errorf("parsing difficulty: %w", err)
	}

	// Solve the challenge
	hash, nonce, err := ls.solveAnubisChallenge(challenge, difficulty)
	if err != nil {
		return fmt.Errorf("solving challenge: %w", err)
	}

	// Submit the solution - this should set the auth cookie
	passURL := fmt.Sprintf("%s/.within.website/x/cmd/anubis/api/pass-challenge?response=%s&nonce=%d&redir=%s&elapsedTime=5000",
		baseURL, hash, nonce, url.QueryEscape(originalURL))

	ls.log("Submitting challenge solution to: %s", passURL)

	// Create request with proper headers
	req, err := http.NewRequest("GET", passURL, nil)
	if err != nil {
		return fmt.Errorf("creating challenge request: %w", err)
	}

	// Set headers similar to browser
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Referer", originalURL)
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "same-origin")

	resp2, err := ls.client.Do(req)
	if err != nil {
		return fmt.Errorf("submitting challenge: %w", err)
	}
	defer resp2.Body.Close()

	ls.log("Challenge submission response status: %d", resp2.StatusCode)

	// Check if we got the auth cookie
	cookies := ls.client.Jar.Cookies(req.URL)
	for _, cookie := range cookies {
		if strings.Contains(cookie.Name, "anubis-auth") {
			ls.log("Got Anubis auth cookie: %s", cookie.Name)
		}
	}

	// The response might be a redirect or HTML page - that's expected
	respBody, _ := io.ReadAll(resp2.Body)
	ls.log("Challenge response length: %d bytes", len(respBody))

	return nil
}

// buildSearchRequest creates the HTTP request for fetching mbox content from lore.
// Returns the request, search URL (for Anubis redirect), and form data (for retries).
func (ls *LoreSearcher) buildSearchRequest(query, mailingList, target string) (*http.Request, string, url.Values, error) {
	baseSearchURL := baseURL + "/all/"
	if mailingList != "" {
		baseSearchURL = baseURL + "/" + mailingList + "/"
	}

	log.Printf("Fetching %s...", target)

	u, err := url.Parse(baseSearchURL)
	if err != nil {
		return nil, "", nil, fmt.Errorf("parsing URL: %w", err)
	}
	q := u.Query()
	q.Set("q", query)
	q.Set("x", "m")
	u.RawQuery = q.Encode()
	searchURL := u.String()

	ls.log("Fetching mbox from: %s", searchURL)
	ls.log("Query: %s", query)

	data := url.Values{}
	data.Set("x", "full threads")

	req, err := http.NewRequest("POST", searchURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, "", nil, fmt.Errorf("creating request: %w", err)
	}

	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8")
	req.Header.Set("Accept-Language", "en-US,en;q=0.5")
	req.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", baseURL)
	req.Header.Set("Connection", "keep-alive")
	req.Header.Set("Referer", searchURL)
	req.Header.Set("Upgrade-Insecure-Requests", "1")
	req.Header.Set("Sec-Fetch-Dest", "document")
	req.Header.Set("Sec-Fetch-Mode", "navigate")
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	req.Header.Set("Sec-Fetch-User", "?1")
	req.Header.Set("Priority", "u=0, i")

	return req, searchURL, data, nil
}

// retryAfterAnubis creates and executes a retry request after solving an Anubis challenge.
func (ls *LoreSearcher) retryAfterAnubis(searchURL string, data url.Values, headers http.Header) (*http.Response, error) {
	ls.log("Retrying original request after solving challenge")

	retryReq, err := http.NewRequest("POST", searchURL, strings.NewReader(data.Encode()))
	if err != nil {
		return nil, fmt.Errorf("creating retry request: %w", err)
	}
	retryReq.Header = headers.Clone()

	resp, err := ls.client.Do(retryReq)
	if err != nil {
		return nil, fmt.Errorf("retry request failed: %w", err)
	}

	ls.log("Retry response status: %d", resp.StatusCode)

	if resp.StatusCode != http.StatusOK {
		retryBody, _ := io.ReadAll(resp.Body)
		resp.Body.Close()
		ls.log("Retry response body (first 500 chars): %s", string(retryBody)[:min(500, len(retryBody))])
		return nil, fmt.Errorf("retry request returned status %d", resp.StatusCode)
	}

	return resp, nil
}

// isAnubisChallenge checks if content appears to be an Anubis bot protection page.
func isAnubisChallenge(content []byte) bool {
	return bytes.Contains(content, []byte("anubis_challenge")) ||
		bytes.Contains(content, []byte("Making sure you&#39;re not a bot"))
}

func (ls *LoreSearcher) FetchMbox(query, mailingList, target string) (string, error) {
	req, searchURL, data, err := ls.buildSearchRequest(query, mailingList, target)
	if err != nil {
		return "", err
	}

	resp, err := ls.client.Do(req)
	if err != nil {
		return "", fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return "", nil
	}
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("request returned status %d", resp.StatusCode)
	}

	var reader io.Reader = resp.Body
	if resp.Header.Get("Content-Encoding") == "gzip" {
		gzReader, err := gzip.NewReader(resp.Body)
		if err != nil {
			return "", fmt.Errorf("creating gzip reader: %w", err)
		}
		defer gzReader.Close()
		reader = gzReader
	}

	content, err := io.ReadAll(reader)
	if err != nil {
		return "", fmt.Errorf("reading content: %w", err)
	}

	mboxContent := string(content)
	ls.log("Received %d bytes (%d lines)", len(content), strings.Count(mboxContent, "\n"))

	if isAnubisChallenge(content) {
		ls.log("Detected Anubis bot protection, solving challenge...")

		if err := ls.handleAnubisChallengeFromResponse(mboxContent, searchURL); err != nil {
			return "", fmt.Errorf("handling Anubis protection: %w", err)
		}

		resp2, err := ls.retryAfterAnubis(searchURL, data, req.Header)
		if err != nil {
			return "", err
		}
		defer resp2.Body.Close()

		reader2 := io.Reader(resp2.Body)
		if resp2.Header.Get("Content-Encoding") == "gzip" {
			gzReader, err := gzip.NewReader(resp2.Body)
			if err != nil {
				return "", fmt.Errorf("creating gzip reader: %w", err)
			}
			defer gzReader.Close()
			reader2 = gzReader
		}

		content2, err := io.ReadAll(reader2)
		if err != nil {
			return "", fmt.Errorf("reading retry content: %w", err)
		}

		mboxContent = string(content2)
		ls.log("Retry received %d bytes (%d lines)", len(content2), strings.Count(mboxContent, "\n"))
	}

	if len(mboxContent) > 2 && mboxContent[0] == '\x1f' && mboxContent[1] == '\x8b' {
		ls.log("Detected gzipped content, decompressing...")

		gzReader, err := gzip.NewReader(strings.NewReader(mboxContent))
		if err != nil {
			return "", fmt.Errorf("creating gzip reader: %w", err)
		}
		defer gzReader.Close()

		decompressed, err := io.ReadAll(gzReader)
		if err != nil {
			return "", fmt.Errorf("decompressing content: %w", err)
		}

		mboxContent = string(decompressed)
		ls.log("Decompressed to %d bytes (%d lines)", len(decompressed), strings.Count(mboxContent, "\n"))
	}

	if !strings.Contains(mboxContent, "From ") {
		return "", fmt.Errorf("response doesn't appear to be mbox format")
	}

	return mboxContent, nil
}

// streamResponse holds a streaming response that the caller must close
type streamResponse struct {
	reader   io.Reader
	response *http.Response
	gzReader *gzip.Reader
}

func (sr *streamResponse) Read(p []byte) (int, error) {
	return sr.reader.Read(p)
}

func (sr *streamResponse) Close() error {
	if sr.gzReader != nil {
		sr.gzReader.Close()
	}
	return sr.response.Body.Close()
}

// FetchStream returns a streaming reader for the mbox content.
// The caller must close the returned streamResponse when done.
// Returns nil (not an error) if no results found (404).
func (ls *LoreSearcher) FetchStream(query, mailingList, target string) (*streamResponse, error) {
	req, searchURL, data, err := ls.buildSearchRequest(query, mailingList, target)
	if err != nil {
		return nil, err
	}

	resp, err := ls.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	if resp.StatusCode == http.StatusNotFound {
		resp.Body.Close()
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("request returned status %d", resp.StatusCode)
	}

	var bodyReader io.Reader = resp.Body
	var gzReader *gzip.Reader

	if resp.Header.Get("Content-Encoding") == "gzip" {
		gzReader, err = gzip.NewReader(resp.Body)
		if err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("creating gzip reader: %w", err)
		}
		bodyReader = gzReader
	}

	peek := make([]byte, anubisPeekSize)
	n, peekErr := io.ReadFull(bodyReader, peek)
	peek = peek[:n]

	if isAnubisChallenge(peek) {
		ls.log("Detected Anubis bot protection, solving challenge...")

		rest, _ := io.ReadAll(bodyReader)
		fullBody := append(peek, rest...)

		if gzReader != nil {
			gzReader.Close()
		}
		resp.Body.Close()

		if err := ls.handleAnubisChallengeFromResponse(string(fullBody), searchURL); err != nil {
			return nil, fmt.Errorf("handling Anubis protection: %w", err)
		}

		resp, err = ls.retryAfterAnubis(searchURL, data, req.Header)
		if err != nil {
			return nil, err
		}

		bodyReader = resp.Body
		gzReader = nil

		if resp.Header.Get("Content-Encoding") == "gzip" {
			gzReader, err = gzip.NewReader(resp.Body)
			if err != nil {
				resp.Body.Close()
				return nil, fmt.Errorf("creating gzip reader: %w", err)
			}
			bodyReader = gzReader
		}

		timeoutReader := NewIdleTimeoutReader(bodyReader, idleTimeoutSeconds*time.Second)
		return &streamResponse{reader: timeoutReader, response: resp, gzReader: gzReader}, nil
	}

	if peekErr != nil && peekErr != io.EOF && peekErr != io.ErrUnexpectedEOF {
		if gzReader != nil {
			gzReader.Close()
		}
		resp.Body.Close()
		return nil, fmt.Errorf("reading response: %w", peekErr)
	}

	combinedReader := io.MultiReader(bytes.NewReader(peek), bodyReader)

	if len(peek) >= 2 && peek[0] == 0x1f && peek[1] == 0x8b {
		ls.log("Detected gzipped content (magic bytes), decompressing...")
		gzReader, err = gzip.NewReader(combinedReader)
		if err != nil {
			resp.Body.Close()
			return nil, fmt.Errorf("creating gzip reader for content: %w", err)
		}
		combinedReader = gzReader
	}

	timeoutReader := NewIdleTimeoutReader(combinedReader, idleTimeoutSeconds*time.Second)
	return &streamResponse{reader: timeoutReader, response: resp, gzReader: gzReader}, nil
}

func validateMaildirPath(destPath string) error {
	// Check if any of the subdirectories exist
	subdirs := []string{"cur", "new", "tmp"}
	for _, subdir := range subdirs {
		subPath := filepath.Join(destPath, subdir)
		if _, err := os.Stat(subPath); err != nil {
			return fmt.Errorf("invalid maildir '%s' - sub-directory '%s' missing", destPath, subdir)
		}
	}

	return nil
}

func createMaildirStructure(destPath string) error {
	subdirs := []string{"cur", "new", "tmp"}
	for _, subdir := range subdirs {
		subPath := filepath.Join(destPath, subdir)
		if err := os.MkdirAll(subPath, maildirMode); err != nil {
			return fmt.Errorf("creating directory %s: %w", subPath, err)
		}
	}
	return nil
}

func parseMboxMessages(mboxContent string) []string {
	var messages []string
	lines := strings.Split(mboxContent, "\n")
	var currentMessage strings.Builder

	for i, line := range lines {
		// Start of new message (From line)
		if strings.HasPrefix(line, "From ") && i > 0 {
			// Save previous message if it has content
			if currentMessage.Len() > 0 {
				messages = append(messages, currentMessage.String())
				currentMessage.Reset()
			}
		}

		// Add line to current message (skip the "From " line itself)
		if !strings.HasPrefix(line, "From ") {
			if currentMessage.Len() > 0 {
				currentMessage.WriteString("\n")
			}
			currentMessage.WriteString(line)
		}
	}

	// Add the last message
	if currentMessage.Len() > 0 {
		messages = append(messages, currentMessage.String())
	}

	return messages
}

func cachePath(maildirPath string) string {
	return filepath.Join(maildirPath, ".lorefetch-cache.gob")
}

func loadCache(maildirPath string) (*MaildirCache, error) {
	cachePath := cachePath(maildirPath)
	file, err := os.Open(cachePath)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("opening cache file: %w", err)
	}
	defer file.Close()

	var cache MaildirCache
	decoder := gob.NewDecoder(file)
	if err := decoder.Decode(&cache); err != nil {
		return nil, fmt.Errorf("decoding cache: %w", err)
	}
	dbgLog("loaded cache of %d entries\n", len(cache.Cache))
	return &cache, nil
}

func loadOrInitCache(maildirPath string) (*MaildirCache, error) {
	cache, err := loadCache(maildirPath)
	if cache == nil && err == nil {
		dbgLog("failed to load cache, initializing from existing content...")
		m, err := initCache(maildirPath)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize maildir cache: %w", err)
		}
		return &MaildirCache{
			Version: cacheVersion,
			Cache:   m,
		}, nil
	}
	return cache, err
}

func saveCache(cache *MaildirCache, maildirPath string) error {
	dbgLog("saving cache")
	cachePath := cachePath(maildirPath)

	file, err := os.Create(cachePath)
	if err != nil {
		return fmt.Errorf("creating cache file: %w", err)
	}
	defer file.Close()

	enc := gob.NewEncoder(file)
	if err := enc.Encode(cache); err != nil {
		return fmt.Errorf("encoding cache: %w", err)
	}
	return nil
}

func initCache(maildirPath string) (map[string]bool, error) {
	existingMail := make(map[string]bool)

	entries, err := os.ReadDir(filepath.Join(maildirPath, "new"))
	if err != nil {
		// TODO: include original error
		return nil, fmt.Errorf("failed to read path '%s/new': %w", maildirPath, err)
	}

	for _, entry := range entries {
		existingMail[entry.Name()] = true
	}

	entries, err = os.ReadDir(filepath.Join(maildirPath, "cur"))
	if err != nil {
		// TODO: include original error
		return nil, fmt.Errorf("failed to read path '%s/cur'", maildirPath)
	}

	for _, entry := range entries {
		filename := entry.Name()
		ndxOfColon2 := strings.LastIndex(filename, ":2")
		if ndxOfColon2 == -1 {
			// not a mail file
			continue
		}
		existingMail[filename[:ndxOfColon2]] = true
	}

	return existingMail, nil
}

func saveAsMaildir(mboxContent, destPath string) error {
	messages := parseMboxMessages(mboxContent)
	if len(messages) == 0 {
		return fmt.Errorf("no messages found in mbox content")
	}
	newPath := filepath.Join(destPath, "new")

	cache, err := loadOrInitCache(destPath)
	if err != nil {
		return fmt.Errorf("failed to get a cache: %w", err)
	}

	numSaved := 0
	for i, message := range messages {
		rdr := strings.NewReader(message)
		msg, err := mail.ReadMessage(rdr)
		if err != nil {
			return fmt.Errorf("cannot parse mail entry %d", i)
		}
		msgId := msg.Header.Get("Message-ID")
		if msgId == "" {
			panic("assertion failed - found message w/o a Message-ID")
		}

		hash := sha1.Sum([]byte(msgId))

		// hash of message-id
		filename := fmt.Sprintf("%x", hash)

		if cache.Exists(filename) {
			continue // skip
		}

		filePath := filepath.Join(newPath, filename)
		if err := os.WriteFile(filePath, []byte(message), mailFileMode); err != nil {
			return fmt.Errorf("writing message to %s: %w", filePath, err)
		}
		cache.Add(filename)
		numSaved += 1
	}

	log.Printf("%d new of %d messages fetched", numSaved, len(messages))
	if err = saveCache(cache, destPath); err != nil {
		log.Printf("warning: failed to save maildir cache")
	}
	return nil
}

// streamToMaildir reads messages from a streaming mbox source and writes them
// to a maildir incrementally. It saves cache checkpoints periodically to enable
// resume on interruption. Messages are written to tmp/ first then renamed to
// new/ for atomic writes.
func streamToMaildir(stream *streamResponse, destPath string, originalQuery string) error {
	defer stream.Close()

	tmpPath := filepath.Join(destPath, "tmp")
	newPath := filepath.Join(destPath, "new")

	cache, err := loadOrInitCache(destPath)
	if err != nil {
		return fmt.Errorf("failed to get a cache: %w", err)
	}

	parser := NewMboxStreamParser(stream)

	numTotal := 0
	numSaved := 0
	lastCheckpoint := time.Now()

	for {
		msgBytes, err := parser.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			// Save cache for deduplication but don't update fetch time.
			// This ensures the next run will re-fetch from the same point
			// rather than skipping messages that arrived during this fetch.
			saveCache(cache, destPath)
			return fmt.Errorf("reading message %d: %w", numTotal+1, err)
		}

		numTotal++

		// Parse message to get Message-ID
		msg, err := mail.ReadMessage(bytes.NewReader(msgBytes))
		if err != nil {
			log.Printf("warning: cannot parse message %d, skipping", numTotal)
			continue
		}

		msgId := msg.Header.Get("Message-ID")
		if msgId == "" {
			log.Printf("warning: message %d has no Message-ID, skipping", numTotal)
			continue
		}

		hash := sha1.Sum([]byte(msgId))
		filename := fmt.Sprintf("%x", hash)

		if cache.Exists(filename) {
			continue // Already have this message
		}

		// Write to tmp first (atomic write pattern)
		tmpFile := filepath.Join(tmpPath, filename)
		newFile := filepath.Join(newPath, filename)

		if err := os.WriteFile(tmpFile, msgBytes, mailFileMode); err != nil {
			return fmt.Errorf("writing message to %s: %w", tmpFile, err)
		}

		if err := os.Rename(tmpFile, newFile); err != nil {
			os.Remove(tmpFile) // Clean up on failure
			return fmt.Errorf("moving message to %s: %w", newFile, err)
		}

		cache.Add(filename)
		numSaved++

		// Checkpoint: save cache periodically for resume capability
		shouldCheckpoint := numSaved%cacheCheckpointMessages == 0 ||
			time.Since(lastCheckpoint) >= cacheCheckpointInterval

		if shouldCheckpoint && numSaved > 0 {
			if err := saveCache(cache, destPath); err != nil {
				log.Printf("warning: failed to save checkpoint: %v", err)
			}
			lastCheckpoint = time.Now()
			log.Printf("Progress: %d messages (%d new)", numTotal, numSaved)
		}
	}

	// Final save with updated fetch time
	cache.UpdateFetchTime(originalQuery)
	if err := saveCache(cache, destPath); err != nil {
		log.Printf("warning: failed to save final cache: %v", err)
	}

	log.Printf("%d new of %d messages fetched", numSaved, numTotal)
	return nil
}

var config Config

func main() {

	flag.StringVar(&config.Query, "query", "", "Xapian search query (required)")
	flag.StringVar(&config.Query, "q", "", "-query shorthand")
	flag.StringVar(&config.List, "list", "", "Mailing list name")
	flag.StringVar(&config.List, "l", "", "-list shorthand")
	flag.StringVar(&config.Maildir, "maildir", "", "Save as maildir format (creates cur/new/tmp directories)")
	flag.StringVar(&config.Mbox, "mbox", "", "Save as mbox file")
	flag.Var(&config.Verbose, "verbose", "verbosity level (0=quiet, 1=info, 2=debug)")
	flag.Var(&config.Verbose, "v", "-verbose shorthand")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s --query 'search terms' [options]\n\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "Download relevant mailing list threads from lore.kernel.org\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
		fmt.Fprintf(os.Stderr, "\nExamples:\n")
		fmt.Fprintf(os.Stderr, "  * all threads in the last 6 months there jane.example.org is in the CC or TO header\n")
		fmt.Fprintf(os.Stderr, "    %s --query 'l:qemu-devel AND (t:jane@example.org OR f:jane@example.org) AND rt:6.month.ago..now'\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  * limit search to linux-kernel list\n")
		fmt.Fprintf(os.Stderr, "    %s --query 'tcp congestion' --list linux-kernel\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "  * all mail where PATCH is in the subject line of the netdev list\n")
		fmt.Fprintf(os.Stderr, "    %s --query 's:PATCH AND l:netdev'\n", os.Args[0])
		fmt.Fprintf(os.Stderr, "\nXapian search syntax:\n")
		fmt.Fprintf(os.Stderr, "Lorefetch, like lei, submits queries to the remote public-inbox instance.\n")
		fmt.Fprintf(os.Stderr, "public-inbox servers in turn use Xapian for search.\n\n")
		fmt.Fprintf(os.Stderr, "Xapian queries are built by one or more search-prefixes using the AND, OR and NOT operators and parentheses () for grouping\n\n")
		fmt.Fprintf(os.Stderr, "The following is a list of search prefixes supported by public-inbox:\n")
		fmt.Fprintf(os.Stderr, "    s:           match within Subject  e.g. s:\"a quick brown fox\"\n")
		fmt.Fprintf(os.Stderr, "    d:           match date-time range, git \"approxidate\" formats supported\n")
		fmt.Fprintf(os.Stderr, "                 Open-ended ranges such as `d:last.week..' and\n")
		fmt.Fprintf(os.Stderr, "                 `d:..2.days.ago' are supported\n")
		fmt.Fprintf(os.Stderr, "    b:           match within message body, including text attachments\n")
		fmt.Fprintf(os.Stderr, "    nq:          match non-quoted text within message body\n")
		fmt.Fprintf(os.Stderr, "    q:           match quoted text within message body\n")
		fmt.Fprintf(os.Stderr, "    n:           match filename of attachment(s)\n")
		fmt.Fprintf(os.Stderr, "    t:           match within the To header\n")
		fmt.Fprintf(os.Stderr, "    c:           match within the Cc header\n")
		fmt.Fprintf(os.Stderr, "    f:           match within the From header\n")
		fmt.Fprintf(os.Stderr, "    a:           match within the To, Cc, and From headers\n")
		fmt.Fprintf(os.Stderr, "    tc:          match within the To and Cc headers\n")
		fmt.Fprintf(os.Stderr, "    l:           match contents of the List-Id header\n")
		fmt.Fprintf(os.Stderr, "    bs:          match within the Subject and body\n")
		fmt.Fprintf(os.Stderr, "    dfn:         match filename from diff\n")
		fmt.Fprintf(os.Stderr, "    dfa:         match diff removed (-) lines\n")
		fmt.Fprintf(os.Stderr, "    dfb:         match diff added (+) lines\n")
		fmt.Fprintf(os.Stderr, "    dfhh:        match diff hunk header context (usually a function name)\n")
		fmt.Fprintf(os.Stderr, "    dfctx:       match diff context lines\n")
		fmt.Fprintf(os.Stderr, "    dfpre:       match pre-image git blob ID\n")
		fmt.Fprintf(os.Stderr, "    dfpost:      match post-image git blob ID\n")
		fmt.Fprintf(os.Stderr, "    dfblob:      match either pre or post-image git blob ID\n")
		fmt.Fprintf(os.Stderr, "    patchid:     match `git patch-id --stable' output\n")
		fmt.Fprintf(os.Stderr, "    rt:          match received time, like `d:' if sender's clock was correct\n")
		fmt.Fprintf(os.Stderr, "    forpatchid:  the `X-For-Patch-ID' mail header  e.g. forpatchid:stable\n")
		fmt.Fprintf(os.Stderr, "    changeid:    the `X-Change-ID' mail header  e.g. changeid:stable\n\n")
		fmt.Fprintf(os.Stderr, "  Most prefixes are probabilistic, meaning they support stemming\n")
		fmt.Fprintf(os.Stderr, "  and wildcards ('*').  Ranges (such as 'd:') and boolean prefixes\n")
		fmt.Fprintf(os.Stderr, "  do not support stemming or wildcards.\n")
		fmt.Fprintf(os.Stderr, "  The upstream Xapian query parser documentation fully explains\n")
		fmt.Fprintf(os.Stderr, "  the query syntax:\n\n")
		fmt.Fprintf(os.Stderr, "    https://xapian.org/docs/queryparser.html\n")

	}

	flag.Parse()

	if config.Query == "" {
		fmt.Fprintf(os.Stderr, "Error: --query is required\n\n")
		flag.Usage()
		os.Exit(1)
	}

	if config.Maildir != "" && config.Mbox != "" {
		fmt.Fprintf(os.Stderr, "Error: cannot BOTH save to mbox and maildir\n")
		flag.Usage()
		os.Exit(1)
	}

	// Initialize components
	searcher := NewLoreSearcher(config.Verbose >= 2)

	// Determine the query to use (possibly with incremental time constraint)
	queryToUse := config.Query
	var cache *MaildirCache

	if config.Maildir != "" {
		// Check if destination exists
		if _, err := os.Stat(config.Maildir); err == nil {
			if err := validateMaildirPath(config.Maildir); err != nil {
				log.Fatalf("Maildir validation failed: %v", err)
			}
			// Load cache for incremental fetch check
			cache, _ = loadCache(config.Maildir)
		} else {
			// Create maildir structure
			if err := createMaildirStructure(config.Maildir); err != nil {
				log.Fatalf("Failed to create maildir structure: %v", err)
			}
		}

		// Check for incremental fetch (only for maildir, not mbox)
		// CanDoIncrementalFetch handles nil cache (returns 0 for full fetch)
		// To force full fetch, remove .lorefetch-cache.gob from maildir
		sinceTimestamp := cache.CanDoIncrementalFetch(config.Query)
		if sinceTimestamp > 0 {
			queryToUse = buildIncrementalQuery(config.Query, sinceTimestamp)
			sinceTime := time.Unix(sinceTimestamp, 0)
			log.Printf("Incremental fetch since %s", sinceTime.Format("2006-01-02 15:04:05"))
			dbgLog("Incremental query: %s", queryToUse)
		}
	}

	// Determine target identifier for logging (maildir > mbox > query)
	target := config.Query
	if config.Mbox != "" {
		target = config.Mbox
	}
	if config.Maildir != "" {
		target = config.Maildir
	}

	// For maildir mode, use streaming to handle large downloads without timeout
	// and enable resume on interruption through periodic cache checkpoints
	if config.Maildir != "" {
		stream, err := searcher.FetchStream(queryToUse, config.List, target)
		if err != nil {
			log.Fatalf("Failed to fetch %s: %v", target, err)
		}

		// nil stream means no results (404)
		if stream == nil {
			if cache == nil {
				cache, _ = loadOrInitCache(config.Maildir)
			}
			if cache != nil {
				cache.UpdateFetchTime(config.Query)
				if err := saveCache(cache, config.Maildir); err != nil {
					log.Printf("warning: failed to save cache: %v", err)
				}
			}
			log.Printf("0 new messages (no results from query)")
			return
		}

		if err := streamToMaildir(stream, config.Maildir, config.Query); err != nil {
			log.Fatalf("Failed to save to maildir: %v", err)
		}
		return
	}

	// For mbox file and stdout modes, use the buffered approach
	// (these are typically used for smaller fetches or one-time exports)
	mboxContent, err := searcher.FetchMbox(queryToUse, config.List, target)
	if err != nil {
		log.Fatalf("Failed to fetch %s: %v", target, err)
	}

	if strings.TrimSpace(mboxContent) == "" {
		log.Fatal("No results found for your search query")
	}

	if config.Mbox != "" {
		log.Printf("Retrieved mbox with %d lines", strings.Count(mboxContent, "\n"))
		if err := os.WriteFile(config.Mbox, []byte(mboxContent), 0644); err != nil {
			log.Fatalf("Failed to save file: %v", err)
		}
	} else {
		fmt.Println(mboxContent)
	}
}
