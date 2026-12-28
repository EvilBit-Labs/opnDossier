module github.com/EvilBit-Labs/opnDossier

go 1.26.0

toolchain go1.27.5

require (
	charm.land/fang/v2 v2.1.0
	charm.land/glamour/v2 v2.1.0
	charm.land/lipgloss/v2 v2.1.1
	charm.land/log/v2 v2.0.1
	github.com/clbanning/mxj v1.8.4
	github.com/go-playground/validator/v10 v10.30.6
	github.com/k3a/html2text v1.5.3
	github.com/nao1215/markdown v1.3.2
	github.com/sebdah/goldie/v2 v2.8.0
	github.com/spf13/cobra v1.10.2
	github.com/spf13/pflag v1.1.0
	github.com/spf13/viper v1.21.0
	github.com/stretchr/testify v1.12.1
	github.com/yuin/goldmark v1.8.8
	github.com/yuin/goldmark-emoji v1.0.6
	go.uber.org/automaxprocs v1.6.0
	golang.org/x/term v0.49.0
	golang.org/x/text v0.45.0
	gopkg.in/yaml.v3 v3.0.1
)

require (
	charm.land/tone v0.2.0 // indirect
	github.com/bits-and-blooms/bitset v1.30.3 // indirect
	github.com/dlclark/regexp2/v2 v2.18.0 // indirect
	github.com/srwiley/oksvg v0.1.0 // indirect
	github.com/srwiley/rasterx v0.0.0-20261128054241-78f2104be592 // indirect
	golang.org/x/image v0.49.0 // indirect
)

// Pseudo-version survivors (v0.0.0-YYYYMMDDHHMMSS-<commit>) — tracked here for
// supply-chain auditability. Each is retained because no tagged upstream release
// exists as of 2026-04-19. Criterion for keeping a pseudo-version: (1) module is
// a transitive dep we cannot drop without removing a first-class feature, (2)
// upstream has published zero semver tags or the package is explicitly
// experimental. Re-evaluate when upstream tags a release.
//
//   - github.com/charmbracelet/ultraviolet         — no tagged releases; transitive of charmbracelet/fang
//   - github.com/charmbracelet/x/exp/charmtone     — charmbracelet experimental pkg; no tagged release
//   - github.com/charmbracelet/x/exp/slice         — charmbracelet experimental pkg; no tagged release
//   - github.com/olekukonko/cat                    — no tagged releases; transitive of olekukonko/tablewriter
//   - github.com/xo/terminfo                       — no tagged releases; transitive of charmbracelet/colorprofile
//   - golang.org/x/exp                             — upstream policy: x/exp ships only as pseudo-versions
//   - gopkg.in/check.v1                            — test-only transitive of gopkg.in/yaml.v3; upstream ships pseudo-versions
require (
	github.com/alecthomas/chroma/v2 v2.27.0 // indirect
	github.com/aymerick/douceur v0.2.0 // indirect
	github.com/charmbracelet/colorprofile v0.4.3
	github.com/charmbracelet/ultraviolet v0.0.0-20261216112014-4a8c41abade1 // indirect; no tagged release (transitive of charm.land/lipgloss/v2 via charmbracelet/fang)
	github.com/charmbracelet/x/ansi v0.12.2 // indirect
	github.com/charmbracelet/x/exp/slice v0.1.0 // indirect; charmbracelet experimental pkg; no tagged release
	github.com/charmbracelet/x/term v0.2.2 // indirect
	github.com/charmbracelet/x/termios v0.1.1 // indirect
	github.com/charmbracelet/x/windows v0.2.2 // indirect
	github.com/clipperhouse/displaywidth v0.11.0 // indirect
	github.com/clipperhouse/uax29/v2 v2.7.0 // indirect
	github.com/cpuguy83/go-md2man/v2 v2.0.7 // indirect
	github.com/fsnotify/fsnotify v1.10.1 // indirect
	github.com/gabriel-vasile/mimetype v1.4.17 // indirect
	github.com/go-logfmt/logfmt v0.6.1 // indirect
	github.com/go-playground/locales v0.14.2 // indirect
	github.com/go-playground/universal-translator v0.18.2 // indirect
	github.com/go-viper/mapstructure/v2 v2.6.0 // indirect
	github.com/gorilla/css v1.0.1 // indirect
	github.com/inconshreveable/mousetrap v1.1.0 // indirect
	github.com/karrick/godirwalk v1.17.0 // indirect
	github.com/leodido/go-urn v1.5.0 // indirect
	github.com/lucasb-eyer/go-colorful v1.5.0 // indirect
	github.com/mattn/go-runewidth v0.0.34 // indirect
	github.com/microcosm-cc/bluemonday v1.0.27 // indirect
	github.com/muesli/cancelreader v0.2.2 // indirect
	github.com/muesli/mango v0.2.0 // indirect
	github.com/muesli/mango-cobra v1.3.0 // indirect
	github.com/muesli/mango-pflag v0.2.0 // indirect
	github.com/muesli/roff v0.1.0 // indirect
	github.com/pelletier/go-toml/v2 v2.4.3 // indirect
	github.com/pmezard/go-difflib v1.0.0 // indirect
	github.com/rivo/uniseg v0.4.7 // indirect
	github.com/russross/blackfriday/v2 v2.1.0 // indirect
	github.com/sagikazarmark/locafero v0.12.0 // indirect
	github.com/sergi/go-diff v1.4.5 // indirect
	github.com/spf13/afero v1.16.1 // indirect
	github.com/spf13/cast v1.11.0 // indirect
	github.com/subosito/gotenv v1.6.0 // indirect
	github.com/xo/terminfo v1.4.0 // indirect; no tagged release (transitive of charmbracelet/colorprofile via fang)
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/crypto v0.62.0 // indirect
	golang.org/x/exp v0.0.0-20261221221335-b60be12c2001 // indirect; upstream policy: x/exp ships only as pseudo-versions
	golang.org/x/net v0.65.0 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/sys v0.51.0 // indirect
	gopkg.in/check.v1 v1.0.0-20201130134442-10cb98267c6c // indirect; no tagged release (test-only transitive of gopkg.in/yaml.v3)
)
