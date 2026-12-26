package oci

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	manifestMediaType = "application/vnd.oci.image.manifest.v1+json"
	configMediaType   = "application/vnd.oci.image.config.v1+json"
	indexMediaType    = "application/vnd.nix.cache.index.v1+json"
	tokenTTL          = 240 * time.Second
)

type Client struct {
	Repo      string
	Registry  string
	AuthToken string // GitHub PAT / GITHUB_TOKEN (optional for public pull)
	HTTP      *http.Client

	mu        sync.Mutex
	ociToken  string
	tokenTime time.Time
	tokenPush bool
}

func NewClient(repo, registry, authToken string) *Client {
	if registry == "" {
		registry = "ghcr.io"
	}
	return &Client{
		Repo:      repo,
		Registry:  registry,
		AuthToken: authToken,
		HTTP: &http.Client{
			Timeout: 5 * time.Minute,
		},
	}
}

func (c *Client) baseURL() string {
	return fmt.Sprintf("https://%s/v2/%s/nix-cache", c.Registry, c.Repo)
}

func (c *Client) getToken(ctx context.Context, push, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !force && c.ociToken != "" && time.Since(c.tokenTime) < tokenTTL && (!push || c.tokenPush) {
		return c.ociToken, nil
	}

	actions := "pull"
	if push {
		actions = "pull,push"
	}
	scope := fmt.Sprintf("repository:%s/nix-cache:%s", c.Repo, actions)
	tokenURL := fmt.Sprintf("https://%s/token?scope=%s&service=%s", c.Registry, scope, c.Registry)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, tokenURL, nil)
	if err != nil {
		return "", err
	}
	if c.AuthToken != "" {
		creds := base64.StdEncoding.EncodeToString([]byte("token:" + c.AuthToken))
		req.Header.Set("Authorization", "Basic "+creds)
	}

	tokenClient := &http.Client{Timeout: 15 * time.Second}
	resp, err := tokenClient.Do(req)
	if err != nil {
		if c.AuthToken != "" {
			c.ociToken = c.AuthToken
			c.tokenTime = time.Now()
			c.tokenPush = push
			return c.ociToken, nil
		}
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusOK {
		var payload struct {
			Token string `json:"token"`
		}
		if err := json.NewDecoder(resp.Body).Decode(&payload); err == nil && payload.Token != "" {
			c.ociToken = payload.Token
			c.tokenTime = time.Now()
			c.tokenPush = push
			return c.ociToken, nil
		}
	}

	if c.AuthToken != "" {
		c.ociToken = c.AuthToken
		c.tokenTime = time.Now()
		c.tokenPush = push
		return c.ociToken, nil
	}
	return "", fmt.Errorf("failed to obtain OCI token (HTTP %d)", resp.StatusCode)
}

func isRetryableStatus(code int) bool {
	return code == http.StatusTooManyRequests ||
		code == http.StatusBadGateway ||
		code == http.StatusServiceUnavailable ||
		code == http.StatusGatewayTimeout
}

func (c *Client) doWithRetry(ctx context.Context, push bool, buildReq func(token string) (*http.Request, error)) (*http.Response, error) {
	refreshed := false
	backoff := 500 * time.Millisecond

	for attempt := 0; attempt < 4; attempt++ {
		tok, err := c.getToken(ctx, push, refreshed)
		if err != nil && c.AuthToken != "" {
			return nil, err
		}

		req, err := buildReq(tok)
		if err != nil {
			return nil, err
		}
		resp, err := c.HTTP.Do(req)
		if err != nil {
			if attempt == 3 {
				return nil, err
			}
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			continue
		}

		if resp.StatusCode == http.StatusUnauthorized && !refreshed {
			resp.Body.Close()
			refreshed = true
			continue
		}
		if isRetryableStatus(resp.StatusCode) && attempt < 3 {
			resp.Body.Close()
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			continue
		}
		return resp, nil
	}
	return nil, fmt.Errorf("request exhausted retries")
}

type Manifest struct {
	SchemaVersion int     `json:"schemaVersion"`
	MediaType     string  `json:"mediaType"`
	Config        Layer   `json:"config"`
	Layers        []Layer `json:"layers"`
}

type Layer struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
	Size      int64  `json:"size"`
}

func (c *Client) GetManifest(ctx context.Context, tag string) (*Manifest, error) {
	url := fmt.Sprintf("%s/manifests/%s", c.baseURL(), tag)
	resp, err := c.doWithRetry(ctx, false, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", manifestMediaType)
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()

	if resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get manifest %s: HTTP %d", tag, resp.StatusCode)
	}
	var m Manifest
	if err := json.NewDecoder(resp.Body).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (c *Client) PutManifest(ctx context.Context, tag string, m Manifest) error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	url := fmt.Sprintf("%s/manifests/%s", c.baseURL(), tag)
	resp, err := c.doWithRetry(ctx, true, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, url, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", manifestMediaType)
		req.ContentLength = int64(len(data))
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("put manifest %s: HTTP %d: %s", tag, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return nil
}

func (c *Client) OpenBlobStream(ctx context.Context, digest string) (*http.Response, error) {
	url := fmt.Sprintf("%s/blobs/%s", c.baseURL(), digest)
	resp, err := c.doWithRetry(ctx, false, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return nil, fmt.Errorf("get blob %s: HTTP %d", digest, resp.StatusCode)
	}
	return resp, nil
}

func (c *Client) GetBlob(ctx context.Context, digest string) ([]byte, error) {
	resp, err := c.OpenBlobStream(ctx, digest)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	return io.ReadAll(resp.Body)
}

func (c *Client) BlobExists(ctx context.Context, digest string) bool {
	url := fmt.Sprintf("%s/blobs/%s", c.baseURL(), digest)
	resp, err := c.doWithRetry(ctx, true, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodHead, url, nil)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}

func FileSHA256(path string) (digest string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()

	h := sha256.New()
	n, err := io.Copy(h, f)
	if err != nil {
		return "", 0, err
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), n, nil
}

func (c *Client) initiateUpload(ctx context.Context) (string, error) {
	url := c.baseURL() + "/blobs/uploads/"
	resp, err := c.doWithRetry(ctx, true, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, nil)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusAccepted && resp.StatusCode != http.StatusCreated {
		return "", fmt.Errorf("initiate blob upload: HTTP %d", resp.StatusCode)
	}
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("initiate blob upload: missing Location header")
	}
	if strings.HasPrefix(loc, "/") {
		loc = "https://" + c.Registry + loc
	}
	return loc, nil
}

func (c *Client) PushBlobFile(ctx context.Context, path string) (string, int64, error) {
	digest, size, err := FileSHA256(path)
	if err != nil {
		return "", 0, err
	}
	if c.BlobExists(ctx, digest) {
		return digest, size, nil
	}

	uploadURL, err := c.initiateUpload(ctx)
	if err != nil {
		return "", 0, err
	}
	sep := "?"
	if strings.Contains(uploadURL, "?") {
		sep = "&"
	}
	putURL := uploadURL + sep + "digest=" + digest

	resp, err := c.doWithRetry(ctx, true, func(tok string) (*http.Request, error) {
		f, err := os.Open(path)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, f)
		if err != nil {
			f.Close()
			return nil, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.ContentLength = size
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", 0, fmt.Errorf("push blob %s: HTTP %d: %s", digest, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return digest, size, nil
}

func (c *Client) PushBlobBytes(ctx context.Context, data []byte) (string, int64, error) {
	sum := sha256.Sum256(data)
	digest := "sha256:" + hex.EncodeToString(sum[:])
	size := int64(len(data))
	if c.BlobExists(ctx, digest) {
		return digest, size, nil
	}

	uploadURL, err := c.initiateUpload(ctx)
	if err != nil {
		return "", 0, err
	}
	sep := "?"
	if strings.Contains(uploadURL, "?") {
		sep = "&"
	}
	putURL := uploadURL + sep + "digest=" + digest

	resp, err := c.doWithRetry(ctx, true, func(tok string) (*http.Request, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodPut, putURL, bytes.NewReader(data))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/octet-stream")
		req.ContentLength = size
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return req, nil
	})
	if err != nil {
		return "", 0, err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusAccepted {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return "", 0, fmt.Errorf("push blob bytes %s: HTTP %d: %s", digest, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return digest, size, nil
}

func BuildIndexManifest(configDigest string, configSize int64, indexDigest string, indexSize int64) Manifest {
	return Manifest{
		SchemaVersion: 2,
		MediaType:     manifestMediaType,
		Config: Layer{
			MediaType: configMediaType,
			Digest:    configDigest,
			Size:      configSize,
		},
		Layers: []Layer{
			{
				MediaType: indexMediaType,
				Digest:    indexDigest,
				Size:      indexSize,
			},
		},
	}
}
