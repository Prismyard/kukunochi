package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/prismyard/kukunochi/internal/helpers"
	"github.com/prismyard/kukunochi/internal/kukupolicy"
	"github.com/prismyard/kukunochi/internal/kukusetup"
	"github.com/prismyard/kukunochi/internal/settings"
	"github.com/prismyard/kukunochi/internal/state"
	"github.com/prismyard/kukunochi/internal/zshcompat"
)

func initTerminal(file *os.File) bool {
	info, err := file.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}

func initPath(value string, tool bool) (string, error) {
	if !utf8.ValidString(value) {
		return "", errors.New("paths must be valid UTF-8")
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		value = filepath.Join(home, strings.TrimPrefix(value, "~"))
	}
	if tool && !strings.ContainsRune(value, '/') {
		found, err := exec.LookPath(value)
		if err != nil {
			return "", err
		}
		value = found
	}
	path, err := filepath.Abs(value)
	if err != nil {
		return "", err
	}
	path, err = filepath.EvalSymlinks(path)
	if err != nil {
		return "", err
	}
	if path == "/" || !utf8.ValidString(path) || strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("select a path other than / without control characters")
	}
	if tool {
		info, err := os.Stat(path)
		if err != nil {
			return "", err
		}
		if !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			return "", errors.New("select an executable file")
		}
	}
	return path, nil
}

func initQuery(ctx context.Context, tool, repo string, environment []string, args ...string) (string, bool) {
	r := helpers.RunProcess(ctx, helpers.ProcessSpec{Path: tool, Args: args, Dir: repo, Env: environment, OutputLimit: 1 << 20})
	return strings.TrimSpace(string(r.Stdout)), r.Err == nil && r.Exit == 0
}

func initInput(input io.Reader) *bufio.Scanner {
	scanner := bufio.NewScanner(input)
	scanner.Buffer(make([]byte, 4096), 1<<20)
	return scanner
}

func askInit(scanner *bufio.Scanner, terminal bool, diag io.Writer, question, fallback string) (string, error) {
	if !terminal {
		return "", fmt.Errorf("%s; use explicit settings when stdin is not a terminal", question)
	}
	if _, err := fmt.Fprint(diag, question); err != nil {
		return "", err
	}
	if fallback != "" {
		if _, err := fmt.Fprintf(diag, " [%s]", strconv.QuoteToGraphic(fallback)); err != nil {
			return "", err
		}
	}
	if _, err := fmt.Fprint(diag, "\n  > "); err != nil {
		return "", err
	}
	if !scanner.Scan() {
		return "", errors.Join(errors.New("setup answer was not read"), scanner.Err())
	}
	answer := strings.TrimSpace(scanner.Text())
	if answer == "" {
		answer = fallback
	}
	if answer == "" {
		return "", errors.New("setup needs a nonempty answer")
	}
	return answer, nil
}

func prepareInit(ctx context.Context, request *kukusetup.Request, workspace, command string, scanner *bufio.Scanner, terminal bool, diag io.Writer) error {
	var err error
	if request.JJ == "" {
		request.JJ = "jj"
	}
	request.JJ, err = initPath(request.JJ, true)
	if err != nil {
		return fmt.Errorf("--jj: %w", err)
	}
	if request.Repository == "" {
		cwd, err := os.Getwd()
		if err != nil {
			return err
		}
		root, ok := initQuery(ctx, request.JJ, cwd, os.Environ(), "--ignore-working-copy", "root")
		if !ok {
			return fmt.Errorf("this folder is not a Jujutsu project; for an existing Git repository run: %s git init --colocate .; then run kuku init again", zshcompat.PasteWord(request.JJ))
		}
		request.Repository = root
	}
	request.Repository, err = initPath(request.Repository, false)
	if err != nil {
		return fmt.Errorf("--repo: %w", err)
	}
	if _, err := settings.CaptureRepositoryIdentity(request.Repository); err != nil {
		return fmt.Errorf("--repo: %w; in an existing Git project run: %s git init --colocate .", err, zshcompat.PasteWord(request.JJ))
	}
	if request.CheckTool == "" {
		if command == "" {
			if !terminal {
				return errors.New("--check is required when stdin is not a terminal; supply --check 'COMMAND', the command that proves a change is good, such as --check 'make test'")
			}
			command, err = askInit(scanner, terminal, diag, "What command proves a change is good? It runs in a clean copy of the commit.", initPolicyCheck(ctx, *request))
			if err != nil {
				return fmt.Errorf("--check: %w; supply --check 'COMMAND', the command that proves a change is good, such as --check 'make test'", err)
			}
		}
		words, err := splitInitCommand(command)
		if err != nil {
			return fmt.Errorf("--check: %w", err)
		}
		request.CheckTool, request.CheckArgs = words[0], words[1:]
	}
	if request.CheckName == "" {
		request.CheckName = request.CheckTool
	}
	if !filepath.IsAbs(request.CheckTool) && strings.ContainsRune(request.CheckTool, '/') {
		if !strings.HasPrefix(request.CheckTool, "~/") {
			request.CheckTool = filepath.Join(workspace, request.CheckTool)
		}
	}
	request.CheckTool, err = initPath(request.CheckTool, true)
	if err != nil {
		return fmt.Errorf("--check-tool: %w", err)
	}
	if request.Git == "" {
		request.Git = "git"
	}
	if request.Git != "" {
		request.Git, err = initPath(request.Git, true)
		if err != nil {
			return fmt.Errorf("--git: %w", err)
		}
	}
	if request.Home != "" {
		request.Home, err = initHomePath(request.Home)
		if err != nil {
			return fmt.Errorf("--home: %w", err)
		}
		return nil
	}
	data := os.Getenv("XDG_DATA_HOME")
	if data == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return fmt.Errorf("--home: %w", err)
		}
		data = filepath.Join(home, ".local/share")
	}
	if !filepath.IsAbs(data) || !utf8.ValidString(data) {
		return errors.New("XDG_DATA_HOME must be absolute; choose a private folder with --home")
	}
	request.Home = filepath.Join(data, "kukunochi/home")
	return nil
}

func initHomePath(value string) (string, error) {
	if !utf8.ValidString(value) {
		return "", errors.New("paths must be valid UTF-8")
	}
	if value == "~" || strings.HasPrefix(value, "~/") {
		home, err := os.UserHomeDir()
		if err != nil {
			return "", err
		}
		value = filepath.Join(home, strings.TrimPrefix(value, "~"))
	}
	path, err := filepath.Abs(value)
	if err != nil || path == "/" || !utf8.ValidString(path) || strings.ContainsAny(path, "\x00\r\n") {
		return "", errors.New("select a canonical private home other than /")
	}
	return path, nil
}

func prepareInitHome(ctx context.Context, request *kukusetup.Request, scanner *bufio.Scanner, terminal bool, diag io.Writer) error {

	config := filepath.Join(request.Home, ".config/jj/config.toml")
	if _, err := os.Lstat(config); err == nil {
		for _, path := range []string{request.Home, filepath.Join(request.Home, ".config"), filepath.Dir(config)} {
			if err := settings.EnsurePrivateRoot(path, []string{request.Repository}); err != nil {
				return fmt.Errorf("default Kuku folder has a symlink component or loose permissions; select --home: %w", err)
			}
		}
		root, _, err := state.OpenReadRoot(filepath.Dir(config))
		if err != nil {
			return fmt.Errorf("default Kuku configuration: %w; select --home", err)
		}
		info, statErr := root.Lstat("config.toml")
		closeErr := root.Close()
		if statErr != nil || closeErr != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
			return errors.New("default Kuku configuration must be a private regular file; select --home")
		}
		_, privateEnv := kukusetup.PrivateEnvironment(request.Home, "")
		for _, field := range []string{"name", "email"} {
			value, ok := initQuery(ctx, request.JJ, request.Repository, privateEnv, "--ignore-working-copy", "config", "get", "user."+field)
			if !ok || value == "" {
				return fmt.Errorf("Kuku's existing user.%s is empty or unreadable; set it in %s or select --home", field, config)
			}
		}
		return nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("default Kuku folder: %w; select --home", err)
	}
	identity := make([]string, 2)
	for i, field := range []string{"name", "email"} {
		value, ok := initQuery(ctx, request.JJ, request.Repository, os.Environ(), "--ignore-working-copy", "config", "get", "user."+field)
		if !ok || value == "" {
			if request.Git != "" {
				value, _ = initQuery(ctx, request.Git, request.Repository, os.Environ(), "config", "--get", "user."+field)
			}
		}
		if value == "" {
			var err error
			value, err = askInit(scanner, terminal, diag, "Your "+field+" for commits?", "")
			if err != nil {
				return fmt.Errorf("identity: %w; set user.%s in jj or git, then run kuku init again", err, field)
			}
		}
		if strings.ContainsAny(value, "\x00\r\n") {
			return fmt.Errorf("identity user.%s must be one nonempty line", field)
		}
		identity[i] = value
	}
	for _, path := range []string{request.Home, filepath.Join(request.Home, ".config"), filepath.Dir(config)} {
		if err := settings.EnsurePrivateRoot(path, []string{request.Repository}); err != nil {
			return fmt.Errorf("default Kuku folder has a symlink component or loose permissions; select --home: %w", err)
		}
	}
	store, err := state.OpenExistingWriter(filepath.Dir(config), []string{request.Repository})
	if err != nil {
		return err
	}
	name, _ := json.Marshal(identity[0])
	email, _ := json.Marshal(identity[1])
	raw := []byte("[user]\nname = " + string(name) + "\nemail = " + string(email) + "\n")
	return errors.Join(store.PublishPrivate("config.toml", raw), store.Close())
}

// This is argv notation, not a shell: quotes and escapes group literal words;
// pipelines, redirections and substitutions are never executed by setup.
func splitInitCommand(command string) ([]string, error) {
	var words []string
	var word strings.Builder
	var quote rune
	escaped, started := false, false
	for _, c := range command {
		if escaped {
			word.WriteRune(c)
			escaped, started = false, true
			continue
		}
		if c == '\\' && quote != '\'' {
			escaped, started = true, true
			continue
		}
		if quote != 0 {
			if c == quote {
				quote = 0
			} else {
				word.WriteRune(c)
			}
			continue
		}
		if c == '\'' || c == '"' {
			quote, started = c, true
			continue
		}
		if unicode.IsSpace(c) {
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
			continue
		}
		if strings.ContainsRune("|;&<>()`", c) || c == 0 {
			return nil, errors.New("use one executable with literal arguments; for shell syntax use sh -c '...' explicitly")
		}
		word.WriteRune(c)
		started = true
	}
	if escaped || quote != 0 {
		return nil, errors.New("unfinished quote or escape in check command")
	}
	if started {
		words = append(words, word.String())
	}
	if len(words) == 0 || words[0] == "" {
		return nil, errors.New("check command needs an executable")
	}
	return words, nil
}

func initPolicyCheck(ctx context.Context, request kukusetup.Request) string {
	primary := request.PrimaryLine
	if primary == "" {
		primary = "main"
	}
	raw, ok := initQuery(ctx, request.JJ, request.Repository, os.Environ(), "--ignore-working-copy", "file", "show", "-r", fmt.Sprintf(`bookmarks(exact:%q)`, primary), ".kuku/policy.json")
	if !ok {
		return ""
	}
	policy, err := kukupolicy.Decode([]byte(raw))
	if err != nil || len(policy.Checks) != 1 {
		return ""
	}
	for _, check := range policy.Checks {

		if check.Tool.Host == "" || len(check.Env) != 0 || check.Params.Dir != "" {
			return ""
		}
		words := []string{zshcompat.PasteWord(check.Tool.Host)}
		for _, arg := range check.Args {
			words = append(words, zshcompat.PasteWord(arg))
		}
		return strings.Join(words, " ")
	}
	return ""
}

func initSummary(diag io.Writer, request kukusetup.Request, result kukusetup.Result) error {
	words := []string{zshcompat.PasteWord(request.CheckTool)}
	for _, arg := range request.CheckArgs {
		words = append(words, zshcompat.PasteWord(arg))
	}
	primary := request.PrimaryLine
	if primary == "" {
		primary = "main"
	}
	_, err := fmt.Fprintf(diag, "Kukunochi setup for %s\n  Protected line %s (%s, same in Git)\n  Jujutsu        %s (%s)\n  Check          %s\n                 %s is %s here; kuku pins its exact bytes. After a system update, run kuku init again.\n  Kuku's folder  %s\nReady. Nothing was moved. Portable settings are in kuku.toml; machine bindings stay private.\nNext: finish a change with jj describe and jj new, then run:\n  kuku check\n  kuku status --profile %s\n  kuku land\nExplicit profile: %s\n", strconv.QuoteToGraphic(request.Repository), primary, result.Main, strconv.QuoteToGraphic(request.JJ), result.JJVersion, strings.Join(words, " "), strconv.QuoteToGraphic(request.CheckName), strconv.QuoteToGraphic(result.CheckTool.Path), strconv.QuoteToGraphic(request.Home), zshcompat.PasteWord(result.ProfileReference), zshcompat.PasteWord(result.ProfileReference))
	return err
}
