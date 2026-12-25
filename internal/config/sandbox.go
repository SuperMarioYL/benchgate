// Package config parses the sandbox-facing parts of eval harness
// configuration: a Harbor/Pier task.toml, a Harbor job-level config.yaml,
// or a docker-compose file. Everything it returns is a surface the model
// under test can potentially reach once the eval starts: environment
// variables injected into the container (inline environment or a compose
// env_file), the network policy that decides whether those variables can
// be spent against a real gateway, and host directories bind-mounted into
// the sandbox.
//
// Harbor's schema is the reference (task.toml schema_version >= 1.1 with
// [environment.env] string pairs and a network_mode of "public",
// "no-network" or "allowlist", defaulting to public). Parsing is tolerant:
// unknown tables and fields are ignored rather than rejected, so Pier and
// self-built harness configs with the same shape parse too.
package config

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	toml "github.com/pelletier/go-toml/v2"
	yaml "gopkg.in/yaml.v3"
)

// Which loader produced a SandboxConfig.
const (
	KindTaskToml = "task_toml"
	KindJobYAML  = "job_yaml"
	KindCompose  = "compose"
)

// Normalized network policies. The audit treats anything not explicitly
// isolated as public: the model container is assumed to have egress unless
// the harness config says otherwise.
const (
	NetworkPublic    = "public"
	NetworkNone      = "none"
	NetworkAllowlist = "allowlist"
)

// mainServiceName is the compose service convention Harbor uses for the
// model/agent container (harbor.constants.MAIN_SERVICE_NAME).
const mainServiceName = "main"

// Where an env occurrence was declared.
const (
	// EnvOriginInline is a value written in the service's environment.
	EnvOriginInline = "inline"
	// EnvOriginEnvFile is a value read from a compose env_file.
	EnvOriginEnvFile = "env_file"
)

// Mount is a host path bind-mounted into the sandbox. Named volumes carry
// no host file surface and are not reported.
type Mount struct {
	HostPath      string
	ContainerPath string
	ReadOnly      bool
}

// EnvOccurrence is one service's declaration of an env var. Compose
// services can declare the same name with different values; every
// occurrence is kept so detection sees a credential even when another
// service overrides the name, and so gate knows each site it must rewrite
// or refuse.
type EnvOccurrence struct {
	// Service is the compose service name; empty for task.toml and job
	// config.yaml, which have a single sandbox.
	Service string
	// Name is the env variable name.
	Name string
	// Value is the raw value as written in the config or env_file.
	Value string
	// Origin is EnvOriginInline or EnvOriginEnvFile.
	Origin string
	// EnvFile is the env_file path as written in the compose service,
	// set only when Origin is EnvOriginEnvFile.
	EnvFile string
}

// SandboxConfig is the set of model-reachable surfaces parsed from one
// config file. Env values are passed through verbatim (including ${VAR}
// host template placeholders) so credential detection can run on them;
// this package never redacts or resolves values.
type SandboxConfig struct {
	// Source is the file path the config was loaded from.
	Source string
	// Kind is one of the Kind* constants.
	Kind string
	// Env is the compatibility name->value union across every sandbox
	// surface. For compose configs it is lossy when services disagree:
	// main's value wins because main is the model container, and the
	// sidecar values remain available in EnvOccurrences. Prefer
	// EnvOccurrences when scanning or rewriting per-service surfaces.
	Env map[string]string
	// EnvOccurrences preserves every env declaration in declaration
	// order (compose env_file entries before a service's inline
	// environment). Detection, rewrite and verification should inspect
	// every occurrence, not only Env.
	EnvOccurrences []EnvOccurrence
	// NetworkMode is the normalized policy: NetworkPublic, NetworkNone or
	// NetworkAllowlist. Defaults to NetworkPublic.
	NetworkMode string
	// AllowedHosts is only populated when NetworkMode is NetworkAllowlist.
	AllowedHosts []string
	// Mounts are the host bind mounts; only compose configs carry mounts.
	Mounts []Mount
	// EnvFileVars names the env vars whose values were read from a compose
	// env_file. The values are in Env like any other injected variable;
	// the names are kept so gate can refuse to rewrite a surface that does
	// not live in the config document itself.
	EnvFileVars []string
}

// Load parses a config file, picking the loader from the file extension.
// .toml is a Harbor task.toml. YAML is ambiguous between a job-level
// config.yaml and a compose file, so the top-level keys decide: a
// "services" key means compose.
func Load(path string) (*SandboxConfig, error) {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".toml":
		return LoadTaskToml(path)
	case ".yaml", ".yml":
		return LoadYAML(path)
	default:
		return nil, fmt.Errorf("unsupported config format %q in %s (want .toml, .yaml or .yml)", filepath.Ext(path), path)
	}
}

// LoadYAML sniffs a YAML file and dispatches to the job config or compose
// loader.
func LoadYAML(path string) (*SandboxConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var probe map[string]any
	if err := yaml.Unmarshal(raw, &probe); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if _, ok := probe["services"]; ok {
		return loadComposeRaw(path, raw)
	}
	return loadJobYAMLRaw(path, raw)
}

// LoadTaskToml parses a Harbor task.toml. The effective network policy is
// the [agent] phase override when set (that is the phase the model under
// test runs in), falling back to the [environment] baseline.
func LoadTaskToml(path string) (*SandboxConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read task config %s: %w", path, err)
	}
	var file taskTomlFile
	if err := toml.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("parse task config %s: %w", path, err)
	}

	networkMode := file.Environment.NetworkMode
	allowedHosts := file.Environment.AllowedHosts
	if file.Agent.NetworkMode != "" {
		networkMode = file.Agent.NetworkMode
		allowedHosts = file.Agent.AllowedHosts
	}
	// Legacy shim still honored by harbor: allow_internet = false means
	// no-network when network_mode is unset.
	if networkMode == "" && file.Environment.AllowInternet != nil && !*file.Environment.AllowInternet {
		networkMode = "no-network"
	}

	env := normalizeEnv(file.Environment.Env)
	return &SandboxConfig{
		Source:         path,
		Kind:           KindTaskToml,
		Env:            env,
		EnvOccurrences: envOccurrences(env),
		NetworkMode:    normalizeNetworkMode(networkMode),
		AllowedHosts:   allowedHosts,
	}, nil
}

// LoadJobConfig parses a Harbor job-level config.yaml. Only the job's
// [environment] section creates sandbox surfaces; per-agent network phase
// overrides are an audit-time refinement and are ignored here.
func LoadJobConfig(path string) (*SandboxConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read job config %s: %w", path, err)
	}
	return loadJobYAMLRaw(path, raw)
}

func loadJobYAMLRaw(path string, raw []byte) (*SandboxConfig, error) {
	var file jobYAMLFile
	if err := yaml.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("parse job config %s: %w", path, err)
	}
	if file.Environment == nil {
		return &SandboxConfig{
			Source:      path,
			Kind:        KindJobYAML,
			Env:         map[string]string{},
			NetworkMode: NetworkPublic,
		}, nil
	}

	networkMode := file.Environment.NetworkMode
	if networkMode == "" && file.Environment.AllowInternet != nil && !*file.Environment.AllowInternet {
		networkMode = "no-network"
	}
	env := normalizeEnv(file.Environment.Env)
	return &SandboxConfig{
		Source:         path,
		Kind:           KindJobYAML,
		Env:            env,
		EnvOccurrences: envOccurrences(env),
		NetworkMode:    normalizeNetworkMode(networkMode),
		AllowedHosts:   file.Environment.AllowedHosts,
	}, nil
}

// LoadCompose parses a docker-compose file. Env vars are the union across
// services and their env_file entries: the model container shares the
// compose network with the sidecars, so a credential parked in any service
// env is in scope. Mounts are the bind mounts across services; named
// volumes are skipped.
func LoadCompose(path string) (*SandboxConfig, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read compose file %s: %w", path, err)
	}
	return loadComposeRaw(path, raw)
}

func loadComposeRaw(path string, raw []byte) (*SandboxConfig, error) {
	var file composeFile
	if err := yaml.Unmarshal(raw, &file); err != nil {
		return nil, fmt.Errorf("parse compose file %s: %w", path, err)
	}
	if len(file.Services) == 0 {
		return nil, fmt.Errorf("compose file %s defines no services", path)
	}

	names := make([]string, 0, len(file.Services))
	for name := range file.Services {
		names = append(names, name)
	}
	sort.Strings(names)

	cfg := &SandboxConfig{
		Source:      path,
		Kind:        KindCompose,
		NetworkMode: NetworkNone,
	}
	anyEgress := false
	for _, name := range names {
		svc := file.Services[name]

		// Compose applies env_file first, then lets the inline
		// environment override it.
		if err := cfg.recordEnvFiles(path, name, svc.EnvFile); err != nil {
			return nil, err
		}

		switch env := svc.Environment.(type) {
		case map[string]any:
			normalized := normalizeEnv(env)
			keys := make([]string, 0, len(normalized))
			for k := range normalized {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				cfg.recordEnv(EnvOccurrence{
					Service: name,
					Name:    k,
					Value:   normalized[k],
					Origin:  EnvOriginInline,
				})
			}
		case []any:
			for _, item := range env {
				kv, ok := item.(string)
				if !ok {
					continue
				}
				// "KEY" alone is a host passthrough; the name is still a
				// surface even though the value is unknown here.
				k, val, _ := strings.Cut(kv, "=")
				if k != "" {
					cfg.recordEnv(EnvOccurrence{
						Service: name,
						Name:    k,
						Value:   val,
						Origin:  EnvOriginInline,
					})
				}
			}
		}

		for _, spec := range svc.Volumes {
			if m, ok := parseBindMount(spec); ok {
				cfg.Mounts = append(cfg.Mounts, m)
			}
		}

		mode, _ := svc.NetworkMode.(string)
		if normalizeNetworkMode(mode) != NetworkNone {
			anyEgress = true
		}
	}
	cfg.Env = envMapFromOccurrences(cfg.EnvOccurrences)
	// Conservative: if any service can leave the compose network, treat
	// the whole sandbox as public.
	if anyEgress {
		cfg.NetworkMode = NetworkPublic
	}
	return cfg, nil
}

// AllEnvOccurrences returns every env declaration recorded for the
// sandbox. Loaded configs always populate EnvOccurrences; the Env map
// fallback keeps programmatically constructed configs usable as inline
// occurrences.
func (cfg *SandboxConfig) AllEnvOccurrences() []EnvOccurrence {
	if len(cfg.EnvOccurrences) > 0 {
		return cfg.EnvOccurrences
	}
	return envOccurrences(cfg.Env)
}

// recordEnv appends one env occurrence. Env is derived from the full list
// afterwards so the compatibility map never depends on declaration order
// alone.
func (cfg *SandboxConfig) recordEnv(occ EnvOccurrence) {
	cfg.EnvOccurrences = append(cfg.EnvOccurrences, occ)
}

// envOccurrences converts a single-environment loader's map into sorted
// inline occurrences.
func envOccurrences(env map[string]string) []EnvOccurrence {
	names := make([]string, 0, len(env))
	for name := range env {
		names = append(names, name)
	}
	sort.Strings(names)
	out := make([]EnvOccurrence, 0, len(names))
	for _, name := range names {
		out = append(out, EnvOccurrence{Name: name, Value: env[name], Origin: EnvOriginInline})
	}
	return out
}

// envMapFromOccurrences builds the compatibility name->value view.
// Declarations are applied in order, then the main service is applied
// last: main is the model container Harbor measures, so its value is the
// effective one when a sidecar disagrees. The sidecar values stay in
// EnvOccurrences.
func envMapFromOccurrences(occurrences []EnvOccurrence) map[string]string {
	env := make(map[string]string, len(occurrences))
	for _, occ := range occurrences {
		if occ.Service == mainServiceName {
			continue
		}
		env[occ.Name] = occ.Value
	}
	for _, occ := range occurrences {
		if occ.Service == mainServiceName {
			env[occ.Name] = occ.Value
		}
	}
	return env
}

// recordEnvFiles folds the KEY=VALUE files a compose service declares
// into both the occurrence list and EnvFileVars. Paths resolve relative to
// the compose file, as compose does. An unreadable env_file is an error:
// silently skipping it would hide every credential it injects.
func (cfg *SandboxConfig) recordEnvFiles(composePath, service string, spec any) error {
	paths, err := envFilePaths(spec)
	if err != nil {
		return fmt.Errorf("compose file %s: %w", composePath, err)
	}
	for _, declared := range paths {
		p := declared
		if !filepath.IsAbs(p) {
			p = filepath.Join(filepath.Dir(composePath), p)
		}
		raw, err := os.ReadFile(p)
		if err != nil {
			return fmt.Errorf("read env_file %s: %w", p, err)
		}
		for _, line := range strings.Split(string(raw), "\n") {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			key, value, ok := strings.Cut(strings.TrimPrefix(line, "export "), "=")
			key = strings.TrimSpace(key)
			if !ok || key == "" {
				continue
			}
			cfg.recordEnv(EnvOccurrence{
				Service: service,
				Name:    key,
				Value:   strings.Trim(strings.TrimSpace(value), `"'`),
				Origin:  EnvOriginEnvFile,
				EnvFile: declared,
			})
			cfg.EnvFileVars = append(cfg.EnvFileVars, key)
		}
	}
	sort.Strings(cfg.EnvFileVars)
	uniq := cfg.EnvFileVars[:0]
	for i, name := range cfg.EnvFileVars {
		if i == 0 || name != cfg.EnvFileVars[i-1] {
			uniq = append(uniq, name)
		}
	}
	cfg.EnvFileVars = uniq
	return nil
}

// envFilePaths normalizes compose env_file (a single path or a list).
func envFilePaths(spec any) ([]string, error) {
	switch v := spec.(type) {
	case nil:
		return nil, nil
	case string:
		if v == "" {
			return nil, nil
		}
		return []string{v}, nil
	case []any:
		paths := make([]string, 0, len(v))
		for _, item := range v {
			s, ok := item.(string)
			if !ok {
				return nil, fmt.Errorf("env_file entries must be paths, got %T", item)
			}
			paths = append(paths, s)
		}
		return paths, nil
	default:
		return nil, fmt.Errorf("env_file must be a path or a list of paths, got %T", spec)
	}
}

// taskTomlFile mirrors the parts of a Harbor task.toml that create
// surfaces. Unknown tables ([task], [metadata], [verifier], [solution],
// ...) are deliberately not modeled and are ignored by the parser.
//
// [verifier].env is intentionally absent: verifier-side env vars never
// reach the model container.
type taskTomlFile struct {
	SchemaVersion string       `toml:"schema_version"`
	Agent         phaseSection `toml:"agent"`
	Environment   envSection   `toml:"environment"`
}

// phaseSection is the [agent] network phase override.
type phaseSection struct {
	NetworkMode  string   `toml:"network_mode"`
	AllowedHosts []string `toml:"allowed_hosts"`
}

// envSection is shared between the TOML [environment] table and the YAML
// job config "environment" key.
type envSection struct {
	NetworkMode   string         `toml:"network_mode" yaml:"network_mode"`
	AllowInternet *bool          `toml:"allow_internet" yaml:"allow_internet"`
	AllowedHosts  []string       `toml:"allowed_hosts" yaml:"allowed_hosts"`
	Env           map[string]any `toml:"env" yaml:"env"`
}

type jobYAMLFile struct {
	Environment *envSection `yaml:"environment"`
}

type composeFile struct {
	Services map[string]composeService `yaml:"services"`
}

type composeService struct {
	// Environment is either a map (KEY: value) or a list (KEY=value).
	Environment any `yaml:"environment"`
	// EnvFile is a path or list of paths of KEY=VALUE files compose reads
	// and injects alongside Environment.
	EnvFile     any      `yaml:"env_file"`
	Volumes     []string `yaml:"volumes"`
	NetworkMode any      `yaml:"network_mode"`
}

// normalizeNetworkMode maps harness and compose vocabulary onto the three
// audit policies. Unknown or empty modes resolve to public: the audit must
// assume egress unless isolation is explicit.
func normalizeNetworkMode(mode string) string {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "no-network", "none":
		return NetworkNone
	case "allowlist":
		return NetworkAllowlist
	default:
		// "", "public", "bridge", "host", custom networks: egress allowed.
		return NetworkPublic
	}
}

// normalizeEnv flattens scalar env values to strings. A nil value means a
// name-only entry (compose host passthrough) and is kept with an empty
// value; arrays and nested tables are not environment values and are
// dropped.
func normalizeEnv(in map[string]any) map[string]string {
	out := make(map[string]string, len(in))
	for k, v := range in {
		if k == "" {
			continue
		}
		if v == nil {
			out[k] = ""
			continue
		}
		switch v.(type) {
		case string, bool,
			int, int8, int16, int32, int64,
			uint, uint8, uint16, uint32, uint64,
			float32, float64:
			out[k] = fmt.Sprint(v)
		}
	}
	return out
}

// splitVolumeSpec splits a compose volume spec on top-level colons.
// Colons inside ${...} interpolation (for example the :- in
// ${HOME:-/root}) belong to the host path, not to the field separators.
func splitVolumeSpec(spec string) []string {
	var parts []string
	depth, start := 0, 0
	for i := 0; i < len(spec); i++ {
		switch {
		case spec[i] == '$' && i+1 < len(spec) && spec[i+1] == '{':
			depth++
			i++
		case spec[i] == '}' && depth > 0:
			depth--
		case spec[i] == ':' && depth == 0:
			parts = append(parts, spec[start:i])
			start = i + 1
		}
	}
	return append(parts, spec[start:])
}

// parseBindMount parses a compose volume spec into a Mount, keeping only
// host bind mounts ("/abs", "./rel" or a host-interpolated "${VAR}/..."
// source). Compose expands ${VAR} on the host before mounting, so the
// template is still a host path; a named volume behind interpolation is
// over-reported, which is the deliberate direction for an audit. Named
// volumes and anonymous ("container-only") volumes carry no host file
// surface.
func parseBindMount(spec string) (Mount, bool) {
	parts := splitVolumeSpec(spec)
	var host, container, mode string
	switch len(parts) {
	case 2:
		host, container = parts[0], parts[1]
	case 3:
		host, container, mode = parts[0], parts[1], parts[2]
	default:
		return Mount{}, false
	}
	if host == "" || container == "" {
		return Mount{}, false
	}
	if !strings.HasPrefix(host, "/") && !strings.HasPrefix(host, ".") && !strings.Contains(host, "${") {
		return Mount{}, false
	}
	readOnly := false
	for _, flag := range strings.Split(mode, ",") {
		if flag == "ro" {
			readOnly = true
		}
	}
	return Mount{
		HostPath:      host,
		ContainerPath: container,
		ReadOnly:      readOnly,
	}, true
}
