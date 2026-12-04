package welink

import (
	"context"
	"crypto/md5" // WeLink cloud drive wire fingerprint, not an authentication primitive.
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"image"
	_ "image/gif"
	_ "image/jpeg"
	_ "image/png"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"

	"github.com/GuanceCloud/beak-agent-channel-welink/sdk"
)

const maxFileBytes = 32 << 20 // Beak inbound attachment limit
const maxAttachments = 16
const mediaStart = "/:um_begin{"
const mediaEnd = "}/:um_end"

type mediaRef struct {
	link, kind, name string
	size             int64
}

func parseMedia(body string) (string, []mediaRef, error) {
	// Only decode a platform-escaped rich body. Ordinary questions may contain literal entities.
	if !strings.Contains(body, mediaStart) {
		decoded := html.UnescapeString(body)
		if !strings.Contains(decoded, mediaStart) {
			return body, nil, nil
		}
		body = decoded
	}
	var text strings.Builder
	var refs []mediaRef
	for {
		before, after, found := strings.Cut(body, mediaStart)
		text.WriteString(before)
		if !found {
			break
		}
		fields, tail, end := strings.Cut(after, mediaEnd)
		if !end {
			return "", nil, errors.New("incomplete WeLink media descriptor")
		}
		body = tail
		parts := strings.Split(fields, "|")
		if len(parts) < 4 || len(refs) >= maxAttachments {
			return "", nil, errors.New("invalid WeLink attachment list")
		}
		if _, err := driveURL(parts[0]); err != nil {
			return "", nil, err
		}
		kind := ""
		switch parts[1] {
		case "Img":
			kind = sdk.MediaKindImage
		case "File":
			kind = sdk.MediaKindFile
		default:
			return "", nil, errors.New("unsupported WeLink media kind")
		}
		size, err := strconv.ParseInt(parts[2], 10, 64)
		if err != nil || size < 0 || size > maxFileBytes {
			return "", nil, errors.New("invalid WeLink attachment size")
		}
		if !validName(parts[3]) {
			return "", nil, errors.New("invalid WeLink attachment filename")
		}
		refs = append(refs, mediaRef{parts[0], kind, parts[3], size})
	}
	return strings.TrimSpace(text.String()), refs, nil
}
func validName(s string) bool {
	return s != "" && s != "." && s != ".." && len(s) <= 246 &&
		!strings.ContainsAny(s, "/\\:*?<>|\"{}") &&
		strings.IndexFunc(s, unicode.IsControl) < 0
}

func (c client) download(
	ctx context.Context,
	ref mediaRef,
	dir string,
) (sdk.MediaAttachment, error) {
	var info struct {
		URL  string `json:"downloadUrl"`
		Size *int64 `json:"size"`
	}
	var a sdk.MediaAttachment
	if err := c.api(
		ctx,
		"/clouddrive/v1/file/predownload/imrobot",
		map[string]string{"fileLink": ref.link},
		&info,
	); err != nil {
		return a, err
	}
	if info.Size != nil && *info.Size != ref.size {
		return a, errors.New("WeLink attachment size mismatch")
	}
	u, err := driveURL(info.URL)
	if err != nil {
		return a, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return a, err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return a, errors.New("WeLink file download failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return a, fmt.Errorf("WeLink file download HTTP %d", resp.StatusCode)
	}
	file, err := os.CreateTemp(dir, "media-*")
	if err != nil {
		return a, err
	}
	n, copyErr := io.Copy(file, io.LimitReader(resp.Body, ref.size+1))
	closeErr := file.Close()
	if copyErr != nil {
		return a, copyErr
	}
	if closeErr != nil {
		return a, closeErr
	}
	if n != ref.size {
		return a, errors.New("incomplete WeLink attachment")
	}
	contentType := mime.TypeByExtension(filepath.Ext(ref.name))
	if contentType == "" {
		contentType = resp.Header.Get("Content-Type")
	}
	return sdk.MediaAttachment{
		Kind:        ref.kind,
		Source:      sdk.MediaSourcePath,
		Path:        file.Name(),
		SizeBytes:   n,
		FileName:    ref.name,
		ContentType: contentType,
	}, nil
}

type uploadInfo struct {
	SN       string `json:"file_sn"`
	URL      string `json:"upload_url"`
	ObjectID string `json:"object_id"`
}

func (c client) upload(ctx context.Context, a sdk.MediaAttachment) (string, error) {
	if a.Source != sdk.MediaSourcePath || a.Path == "" {
		return "", errors.New("WeLink media requires a host-materialized file")
	}
	if a.Kind != sdk.MediaKindImage && a.Kind != sdk.MediaKindFile {
		return "", errors.New("unsupported WeLink attachment kind")
	}
	if !validName(a.FileName) {
		return "", errors.New("invalid WeLink attachment filename")
	}
	f, err := os.Open(a.Path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", err
	}
	if !st.Mode().IsRegular() || st.Size() > maxFileBytes {
		return "", errors.New("WeLink attachment exceeds file limit")
	}
	fingerprint := md5.New()
	if _, err = io.Copy(fingerprint, io.LimitReader(f, maxFileBytes+1)); err != nil {
		return "", err
	}
	digest := hex.EncodeToString(fingerprint.Sum(nil))
	var info uploadInfo
	if err = c.api(
		ctx,
		"/clouddrive/v1/file/preupload",
		map[string]any{"name": a.FileName, "size": st.Size(), "md5": digest},
		&info,
	); err != nil {
		return "", err
	}
	if info.SN == "" || info.URL == "" && info.ObjectID == "" {
		return "", errors.New("incomplete WeLink preupload response")
	}
	if info.URL != "" {
		if err = c.uploadStream(ctx, info.URL, f, st.Size(), a.FileName); err != nil {
			return "", err
		}
	}
	var code [8]byte
	if _, err = rand.Read(code[:]); err != nil {
		return "", err
	}
	accessCode := hex.EncodeToString(code[:])
	var link struct {
		URL string `json:"url"`
	}
	if err = c.api(
		ctx,
		"/clouddrive/v1/links",
		map[string]string{
			"file_sn":           info.SN,
			"plain_access_code": accessCode,
			"scope":             "enterprise",
		},
		&link,
	); err != nil {
		return "", err
	}
	if _, err = driveURL(link.URL); err != nil {
		return "", err
	}
	if strings.ContainsAny(link.URL, "|{}") {
		return "", errors.New("invalid WeLink external link")
	}
	typ := "File"
	sizeCode := ";;" + accessCode
	extra := "md5:" + digest
	if a.Kind == sdk.MediaKindImage {
		typ = "Img"
		w, h := 0, 0
		if _, err = f.Seek(0, io.SeekStart); err != nil {
			return "", err
		}
		if cfg, _, err := image.DecodeConfig(f); err == nil {
			w, h = cfg.Width, cfg.Height
		}
		sizeCode = fmt.Sprintf("%d;%d;%s", w, h, accessCode)
		extra = "isOriginalImg:0;" + extra
	}
	return mediaStart + strings.Join(
		[]string{link.URL, typ, strconv.FormatInt(st.Size(), 10), a.FileName, "0", sizeCode, extra},
		"|",
	) + mediaEnd, nil
}

func (c client) uploadStream(
	ctx context.Context,
	raw string,
	f *os.File,
	size int64,
	name string,
) error {
	u, err := driveURL(raw)
	if err != nil {
		return err
	}
	q := u.Query()
	q.Set("objectLength", strconv.FormatInt(size, 10))
	u.RawQuery = q.Encode()
	if _, err = f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	// Stream the file between the multipart header and footer with an exact Content-Length.
	var frame strings.Builder
	w := multipart.NewWriter(&frame)
	if _, err = w.CreateFormFile("file", name); err != nil {
		return err
	}
	headerLen := frame.Len()
	if err = w.Close(); err != nil {
		return err
	}
	prefix, suffix := frame.String()[:headerLen], frame.String()[headerLen:]
	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		u.String(),
		io.MultiReader(
			strings.NewReader(prefix),
			io.LimitReader(f, size),
			strings.NewReader(suffix),
		),
	)
	if err != nil {
		return err
	}
	req.ContentLength = int64(frame.Len()) + size
	req.Header.Set("Content-Type", w.FormDataContentType())
	resp, err := c.http.Do(req)
	if err != nil {
		return errors.New("WeLink file upload failed")
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("WeLink file upload HTTP %d", resp.StatusCode)
	}
	var result struct {
		Code string `json:"code"`
	}
	if err = json.NewDecoder(io.LimitReader(resp.Body, maxAPIResponse)).
		Decode(&result); err != nil {
		return err
	}
	if result.Code != "OK" {
		return fmt.Errorf("WeLink file upload code %q", result.Code)
	}
	return nil
}
