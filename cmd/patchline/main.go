// patchline is the command-line tool for publishing patches.
//
// The server address and admin token come from PATCHLINE_SERVER and
// PATCHLINE_TOKEN.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"

	"patchline/internal/protocol"
	"patchline/internal/signing"
)

const usage = `usage: patchline <command> [flags]

  keygen          -out DIR
  app create      -name NAME -public-key FILE
  app list
  release create  -app ID -platform P -version V [-flutter V] -base ARCH=FILE ...
  patch push      -app ID -platform P -version V -key FILE -artifact ARCH=FILE ... [-rollout N]
  patch rollout   -app ID -platform P -version V -number N -percent N
  patch rollback  -app ID -platform P -version V -number N
  patch list      -app ID -platform P -version V

Environment: PATCHLINE_SERVER (e.g. http://localhost:8080), PATCHLINE_TOKEN
`

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	if len(args) == 0 {
		fmt.Print(usage)
		return nil
	}
	cmd := args[0]
	if len(args) > 1 && !strings.HasPrefix(args[1], "-") {
		cmd, args = cmd+" "+args[1], args[1:]
	}
	args = args[1:]
	switch cmd {
	case "keygen":
		return keygen(args)
	case "app create":
		return appCreate(args)
	case "app list":
		return show("GET", "/v1/admin/apps", nil)
	case "release create":
		return releaseCreate(args)
	case "patch push":
		return patchPush(args)
	case "patch rollout":
		return patchUpdate(args, false)
	case "patch rollback":
		return patchUpdate(args, true)
	case "patch list":
		return patchList(args)
	case "help", "-h", "--help":
		fmt.Print(usage)
		return nil
	}
	return fmt.Errorf("unknown command %q\n\n%s", cmd, usage)
}

// pairs collects repeated ARCH=FILE flags.
type pairs map[string]string

func (p pairs) String() string { return fmt.Sprint(map[string]string(p)) }
func (p pairs) Set(v string) error {
	arch, file, ok := strings.Cut(v, "=")
	if !ok || arch == "" || file == "" {
		return errors.New("expected ARCH=FILE")
	}
	p[arch] = file
	return nil
}

// releaseFlags are the flags that identify one release.
type releaseFlags struct{ app, platform, version string }

func (r *releaseFlags) register(fs *flag.FlagSet) {
	fs.StringVar(&r.app, "app", "", "app id")
	fs.StringVar(&r.platform, "platform", "", "android or ios")
	fs.StringVar(&r.version, "version", "", "release version, e.g. 1.4.2+57")
}

func (r *releaseFlags) path() (string, error) {
	if !protocol.ValidIdent(r.app) || !protocol.ValidIdent(r.platform) || !protocol.ValidVersion(r.version) {
		return "", errors.New("-app, -platform and -version are required")
	}
	return fmt.Sprintf("/v1/admin/apps/%s/releases/%s/%s", r.app, r.platform, url.PathEscape(r.version)), nil
}

func hashFile(path string) (sum string, size int64, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	h := sha256.New()
	size, err = io.Copy(h, f)
	return hex.EncodeToString(h.Sum(nil)), size, err
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	out := fs.String("out", ".", "directory to write the key files to")
	if err := fs.Parse(args); err != nil {
		return err
	}
	privPath := filepath.Join(*out, "patchline_private.key")
	pubPath := filepath.Join(*out, "patchline_public.key")
	if _, err := os.Stat(privPath); err == nil {
		return fmt.Errorf("%s already exists; refusing to overwrite a signing key", privPath)
	}
	pub, priv, err := signing.GenerateKey()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(*out, 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(privPath, []byte(priv+"\n"), 0o600); err != nil {
		return err
	}
	if err := os.WriteFile(pubPath, []byte(pub+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("private key: %s  (keep offline; it signs every patch)\npublic key:  %s  (embed in the app, register with `app create`)\n", privPath, pubPath)
	return nil
}

func appCreate(args []string) error {
	fs := flag.NewFlagSet("app create", flag.ContinueOnError)
	name := fs.String("name", "", "display name")
	pubFile := fs.String("public-key", "", "public key file from keygen")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *name == "" || *pubFile == "" {
		return errors.New("-name and -public-key are required")
	}
	pub, err := os.ReadFile(*pubFile)
	if err != nil {
		return err
	}
	return show("POST", "/v1/admin/apps", map[string]string{"name": *name, "public_key": strings.TrimSpace(string(pub))})
}

func releaseCreate(args []string) error {
	fs := flag.NewFlagSet("release create", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	flutter := fs.String("flutter", "", "Flutter version the release was built with")
	base := pairs{}
	fs.Var(base, "base", "ARCH=FILE of the artifact shipped in the store build (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := rf.path(); err != nil {
		return err
	}
	if len(base) == 0 {
		return errors.New("at least one -base ARCH=FILE is required")
	}
	hashes := map[string]string{}
	for arch, file := range base {
		sum, _, err := hashFile(file)
		if err != nil {
			return err
		}
		hashes[arch] = sum
	}
	return show("POST", "/v1/admin/apps/"+rf.app+"/releases", map[string]any{
		"version": rf.version, "platform": rf.platform, "flutter_version": *flutter, "base": hashes,
	})
}

func patchPush(args []string) error {
	fs := flag.NewFlagSet("patch push", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	keyFile := fs.String("key", "", "private key file from keygen")
	percent := fs.Int("rollout", 0, "rollout percentage to publish at (0 = upload only)")
	arts := pairs{}
	fs.Var(arts, "artifact", "ARCH=FILE of the patched artifact (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	if *keyFile == "" || len(arts) == 0 {
		return errors.New("-key and at least one -artifact ARCH=FILE are required")
	}
	if *percent < 0 || *percent > 100 {
		return errors.New("-rollout must be 0-100")
	}
	keyText, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	priv, err := signing.ParsePrivateKey(string(keyText))
	if err != nil {
		return err
	}
	// Hash everything before reserving a patch number, so an unreadable file
	// does not leave an empty patch behind.
	type prepared struct {
		arch, file, sum string
		size            int64
	}
	var files []prepared
	for arch, file := range arts {
		sum, size, err := hashFile(file)
		if err != nil {
			return err
		}
		files = append(files, prepared{arch, file, sum, size})
	}

	var created struct{ Number int }
	if err := call("POST", base+"/patches", nil, nil, &created); err != nil {
		return err
	}
	for _, p := range files {
		sigs, err := signing.Sign(priv, protocol.SigningPayload(rf.app, rf.version, rf.platform, p.arch, created.Number, p.sum, p.size))
		if err != nil {
			return err
		}
		f, err := os.Open(p.file)
		if err != nil {
			return err
		}
		err = call("PUT", fmt.Sprintf("%s/patches/%d/artifacts/%s", base, created.Number, p.arch), f,
			map[string]string{
				protocol.HeaderSignatureEd25519: sigs.Ed25519,
				protocol.HeaderSignatureMLDSA65: sigs.MLDSA65,
				"X-Patchline-Format":            protocol.FormatFull,
			}, nil)
		f.Close()
		if err != nil {
			return fmt.Errorf("patch %d, %s: %w", created.Number, p.arch, err)
		}
		fmt.Printf("uploaded %s  %d bytes  sha256 %s\n", p.arch, p.size, p.sum)
	}
	if *percent > 0 {
		if err := call("PATCH", fmt.Sprintf("%s/patches/%d", base, created.Number), jsonBody(map[string]int{"rollout_percent": *percent}), nil, nil); err != nil {
			return err
		}
	}
	fmt.Printf("patch %d created, rollout %d%%\n", created.Number, *percent)
	return nil
}

func patchUpdate(args []string, rollback bool) error {
	fs := flag.NewFlagSet("patch", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	number := fs.Int("number", 0, "patch number")
	percent := fs.Int("percent", -1, "rollout percentage")
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	if *number < 1 {
		return errors.New("-number is required")
	}
	body := map[string]any{}
	if rollback {
		body["rolled_back"] = true
	} else {
		if *percent < 0 || *percent > 100 {
			return errors.New("-percent must be 0-100")
		}
		body["rollout_percent"] = *percent
	}
	return show("PATCH", fmt.Sprintf("%s/patches/%d", base, *number), body)
}

func patchList(args []string) error {
	fs := flag.NewFlagSet("patch list", flag.ContinueOnError)
	var rf releaseFlags
	rf.register(fs)
	if err := fs.Parse(args); err != nil {
		return err
	}
	base, err := rf.path()
	if err != nil {
		return err
	}
	return show("GET", base+"/patches", nil)
}

func jsonBody(v any) io.Reader {
	b, _ := json.Marshal(v)
	return bytes.NewReader(b)
}

// show calls the API and prints the JSON answer.
func show(method, path string, body any) error {
	var r io.Reader
	if body != nil {
		r = jsonBody(body)
	}
	var out json.RawMessage
	if err := call(method, path, r, nil, &out); err != nil {
		return err
	}
	var pretty bytes.Buffer
	if json.Indent(&pretty, out, "", "  ") == nil {
		fmt.Println(pretty.String())
	}
	return nil
}

func call(method, path string, body io.Reader, headers map[string]string, out any) error {
	server := strings.TrimRight(os.Getenv("PATCHLINE_SERVER"), "/")
	token := os.Getenv("PATCHLINE_TOKEN")
	if server == "" || token == "" {
		return errors.New("set PATCHLINE_SERVER and PATCHLINE_TOKEN")
	}
	req, err := http.NewRequest(method, server+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	// A file body has no known length to net/http; set it so the upload is
	// not sent chunked.
	if f, ok := body.(*os.File); ok {
		if fi, err := f.Stat(); err == nil {
			req.ContentLength = fi.Size()
		}
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}
	if resp.StatusCode >= 300 {
		var e struct{ Error string }
		if json.Unmarshal(data, &e) == nil && e.Error != "" {
			return fmt.Errorf("%s (HTTP %d)", e.Error, resp.StatusCode)
		}
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if out != nil && len(data) > 0 {
		return json.Unmarshal(data, out)
	}
	return nil
}
