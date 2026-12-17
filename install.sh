#!/bin/sh
# Installs px from a GitHub release, or with --local from this source tree.
# Everything runs inside main, called on the last line, so that a truncated
# download (curl ... | sh) does nothing.

DEFAULT_REPO=waterlens/px

usage() {
	cat <<EOF
Usage: install.sh [--repo OWNER/REPO] [--version TAG] [--link NAME,...]
       install.sh --local [--link NAME,...]

Installs px to \${PX_INSTALL_DIR:-\$HOME/.local/bin} and creates the missing
config files in \${XDG_CONFIG_HOME:-\$HOME/.config}/px. Existing files are
never changed.

  --repo OWNER/REPO  download from this GitHub repository
                     (default: \$PX_REPO, else $DEFAULT_REPO)
  --version TAG      install this release, e.g. v0.1.0 (default: the latest)
  --local            build the source tree that contains this script
  --link NAME,...    create symlinks NAME -> px next to px
  -h, --help         show this help
EOF
}

say() { printf '%s\n' "$*"; }
err() { printf 'install.sh: %s\n' "$*" >&2; }
die() {
	err "$@"
	exit 1
}
usage_error() {
	err "$@"
	err "see install.sh --help"
	exit 2
}

cleanup() {
	if [ -n "$partial" ]; then rm -f "$partial"; fi
	if [ -n "$tmp" ]; then rm -rf "$tmp"; fi
}

valid_repo() {
	case $1 in
	*/*/* | /* | */ | */. | */..) return 1 ;;
	*/*) ;;
	*) return 1 ;;
	esac
	case ${1%/*} in *[!A-Za-z0-9-]*) return 1 ;; esac
	case ${1#*/} in *[!A-Za-z0-9._-]*) return 1 ;; esac
}

valid_tag() {
	case $1 in
	*[!A-Za-z0-9.+-]*) return 1 ;;
	v[0-9]*) ;;
	*) return 1 ;;
	esac
}

# Whether $1 is a symlink to px in the install directory, written relative or
# absolute. $dir_phys must be set.
links_to_px() {
	[ -h "$1" ] || return 1
	link=$(readlink "$1") || return 1
	case $link in /*) ;; *) link=$dir/$link ;; esac
	[ "${link##*/}" = px ] || return 1
	link=${link%/*}
	[ "$(cd -P "${link:-/}" 2>/dev/null && pwd -P)" = "$dir_phys" ]
}

# The TOML table for link name $1.
table() {
	case $1 in
	*[!A-Za-z0-9_-]*) printf '[targets."%s"]' "$1" ;;
	*) printf '[targets.%s]' "$1" ;;
	esac
}

# fetch URL FILE: https only, also on redirects.
fetch() {
	code=$(curl --proto =https --proto-redir =https -sSL --retry 3 \
		-o "$2" -w '%{http_code}' "$1") || die "cannot download $1"
	case $code in
	200) ;;
	404) die "not found: $1 (no such release or asset, or the repository is private)" ;;
	*) die "cannot download $1: HTTP $code" ;;
	esac
}

# install_config SOURCE NAME: create $cfgdir/NAME unless anything, even a
# dangling symlink, is there; fails if it was kept. The file appears complete
# and with mode 0600, or not at all: link(2) neither overwrites nor follows an
# existing path.
install_config() {
	dst=$cfgdir/$2
	if [ -e "$dst" ] || [ -h "$dst" ]; then
		say "kept existing $dst"
		return 1
	fi
	partial=$(mktemp "$cfgdir/.$2.XXXXXX") || die "cannot write to $cfgdir"
	{ chmod 600 "$partial" && cat "$1" >"$partial"; } || die "cannot write $partial"
	if ln "$partial" "$dst"; then
		rm -f "$partial"
		partial=
		return 0
	fi
	[ -e "$dst" ] || [ -h "$dst" ] || die "cannot create $dst"
	rm -f "$partial"
	partial=
	say "kept existing $dst"
	return 1
}

main() {
	set -uf
	LC_ALL=C
	export LC_ALL
	unset CDPATH
	tmp=
	partial=
	trap cleanup EXIT
	trap 'exit 1' HUP INT TERM

	repo=
	version=
	links=
	from_source=
	while [ $# -gt 0 ]; do
		case $1 in
		--local) from_source=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		--repo | --version | --link | --repo=* | --version=* | --link=*)
			case $1 in
			*=*)
				opt=${1%%=*}
				val=${1#*=}
				;;
			*)
				[ $# -ge 2 ] || usage_error "$1 needs a value"
				opt=$1
				val=$2
				shift
				;;
			esac
			[ -n "$val" ] || usage_error "$opt needs a value"
			case $opt in
			--repo) repo=$val ;;
			--version) version=$val ;;
			--link) links=${links:+$links,}$val ;;
			esac
			;;
		*) usage_error "unknown argument: $1" ;;
		esac
		shift
	done

	if [ -n "$from_source" ]; then
		[ -z "$repo$version" ] || usage_error "--local cannot be combined with --repo or --version"
	else
		repo=${repo:-${PX_REPO:-$DEFAULT_REPO}}
		valid_repo "$repo" || usage_error "invalid repository: $repo (expected OWNER/REPO)"
		case $version in '' | v*) ;; *) version=v$version ;; esac
		[ -z "$version" ] || valid_tag "$version" || usage_error "invalid version: $version"
	fi
	if [ -n "$links" ]; then
		case ,$links, in *,,*) usage_error "--link has an empty name" ;; esac
	fi
	# The link names become main's positional parameters.
	IFS=,
	# shellcheck disable=SC2086 # split on commas; globbing is off
	set -- $links
	unset IFS
	for name do
		case $name in
		*/* | . | .. | -* | px | px.*) usage_error "invalid link name: $name" ;;
		esac
	done

	dir=${PX_INSTALL_DIR:-}
	if [ -z "$dir" ]; then
		[ -n "${HOME:-}" ] || die "neither HOME nor PX_INSTALL_DIR is set"
		dir=$HOME/.local/bin
	fi
	case $dir in /*) ;; *) dir=$(pwd -P)/$dir ;; esac
	case $dir in ?*/) dir=${dir%/} ;; esac
	# The same rule as px: an empty or relative XDG_CONFIG_HOME is ignored.
	case ${XDG_CONFIG_HOME:-} in
	/*) cfgdir=$XDG_CONFIG_HOME/px ;;
	*)
		[ -n "${HOME:-}" ] || die "neither HOME nor XDG_CONFIG_HOME is set"
		cfgdir=$HOME/.config/px
		;;
	esac

	# Preflight: everything that can refuse, before anything is fetched or written.
	if [ -n "$from_source" ]; then
		command -v cargo >/dev/null || die "--local needs cargo"
		[ -f "$0" ] || die "--local needs the px source tree: run ./install.sh --local in it"
		case $0 in */*) src=${0%/*} ;; *) src=. ;; esac
		src=$(cd -P "$src" && pwd -P) || die "cannot enter the directory of $0"
		[ -f "$src/Cargo.toml" ] && grep -qx 'name = "px"' "$src/Cargo.toml" &&
			[ -f "$src/config.example.toml" ] && [ -f "$src/assets/mihomo.yaml.tmpl" ] ||
			die "$src is not the px source tree"
	else
		command -v curl >/dev/null || die "curl is required"
		command -v tar >/dev/null || die "tar is required"
		if command -v sha256sum >/dev/null; then
			sha256=sha256sum
		elif command -v shasum >/dev/null; then
			sha256='shasum -a 256'
		else
			die "sha256sum or shasum is required to verify the download"
		fi
		case $(uname -s) in
		Linux) os=unknown-linux-musl ;;
		Darwin) os=apple-darwin ;;
		*) die "no release build for $(uname -s); try --local" ;;
		esac
		arch=$(uname -m)
		# Under Rosetta the shell, and so uname, reports x86_64.
		if [ "$os$arch" = apple-darwinx86_64 ] &&
			[ "$(/usr/sbin/sysctl -n sysctl.proc_translated 2>/dev/null)" = 1 ]; then
			arch=arm64
		fi
		case $arch in
		x86_64 | amd64) target=x86_64-$os ;;
		aarch64 | arm64) target=aarch64-$os ;;
		*) die "no release build for $arch; try --local" ;;
		esac
	fi
	[ ! -d "$dir/px" ] || die "$dir/px is a directory; move it away first"
	[ ! -e "$cfgdir" ] || [ -d "$cfgdir" ] || die "$cfgdir is not a directory"
	if [ -e "$dir" ]; then
		[ -d "$dir" ] && [ -w "$dir" ] || die "$dir is not a writable directory"
		dir_phys=$(cd -P "$dir" && pwd -P) || die "cannot enter $dir"
		conflict=
		for name do
			if [ -e "$dir/$name" ] || [ -h "$dir/$name" ]; then
				links_to_px "$dir/$name" && continue
				err "$dir/$name exists and is not a link to px; move it elsewhere first,"
				err "  then set bin = \"<its new path>\" under $(table "$name") in $cfgdir/config.toml"
				conflict=1
			fi
		done
		[ -z "$conflict" ] || exit 1
	fi

	if [ -n "$from_source" ]; then
		say "building px in $src"
		# The JSON names the binary wherever CARGO_TARGET_DIR, build.target-dir
		# or build.target put it.
		json=$(cd "$src" && cargo build --release --locked --message-format=json-render-diagnostics) ||
			die "cargo build failed"
		bin=$(printf '%s\n' "$json" | sed -n 's/.*"executable":"\([^"\\]*\)".*/\1/p')
		[ -n "$bin" ] && [ -x "$bin" ] || die "cannot find the px binary in the output of cargo build"
		example=$src/config.example.toml
		template=$src/assets/mihomo.yaml.tmpl
	else
		if [ -z "$version" ]; then
			out=$(curl --proto =https --proto-redir =https -sSIL --retry 3 -o /dev/null \
				-w '%{http_code} %{url_effective}' "https://github.com/$repo/releases/latest") ||
				die "cannot reach github.com"
			case $out in
			"200 https://github.com/"*/releases/tag/*) version=${out##*/} ;;
			200\ *) die "$repo has no release yet" ;;
			404\ *) die "github.com/$repo not found: the repository does not exist or is private" ;;
			*) die "unexpected answer from github.com: HTTP ${out%% *}" ;;
			esac
			valid_tag "$version" || die "unexpected release tag: $version"
		fi
		asset=px-$version-$target.tar.gz
		base=https://github.com/$repo/releases/download/$version
		tmp=$(mktemp -d "${TMPDIR:-/tmp}/px-install.XXXXXX") || die "cannot create a temporary directory"
		say "downloading $repo $version for $target"
		fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
		want=$(awk -v f="$asset" 'NF == 2 && $2 == f { print $1 }' "$tmp/SHA256SUMS")
		case $want in
		'') die "SHA256SUMS has no entry for $asset" ;;
		*[!0-9a-f]*) die "SHA256SUMS has a malformed or repeated entry for $asset" ;;
		esac
		[ ${#want} -eq 64 ] || die "SHA256SUMS has a malformed entry for $asset"
		fetch "$base/$asset" "$tmp/$asset"
		got=$($sha256 <"$tmp/$asset") || die "cannot compute the checksum of $asset"
		[ "${got%% *}" = "$want" ] || die "checksum mismatch for $asset"
		mkdir "$tmp/x" || die "cannot create $tmp/x"
		tar -xzf "$tmp/$asset" -C "$tmp/x" px config.example.toml assets/mihomo.yaml.tmpl ||
			die "cannot unpack $asset"
		for f in px config.example.toml assets/mihomo.yaml.tmpl; do
			[ -f "$tmp/x/$f" ] && [ ! -h "$tmp/x/$f" ] || die "$asset: $f is not a regular file"
		done
		bin=$tmp/x/px
		example=$tmp/x/config.example.toml
		template=$tmp/x/assets/mihomo.yaml.tmpl
	fi

	# A new file renamed over the old one: writing in place fails while px
	# runs (Linux) or breaks its cached code signature (macOS).
	mkdir -p "$dir" || die "cannot create $dir"
	partial=$(mktemp "$dir/.px.XXXXXX") || die "cannot write to $dir"
	{ cp "$bin" "$partial" && chmod 755 "$partial" && mv -f "$partial" "$dir/px"; } ||
		die "cannot install $dir/px"
	partial=
	if v=$("$dir/px" --version </dev/null 2>/dev/null); then
		say "installed $dir/px ($v)"
	else
		say "installed $dir/px"
		err "warning: $dir/px --version failed"
	fi

	(umask 077 && mkdir -p "$cfgdir") || die "cannot create $cfgdir"
	if install_config "$example" config.toml; then
		say "created $cfgdir/config.toml: replace its example nodes with your own"
	fi
	if install_config "$template" mihomo.yaml.tmpl; then
		say "created $cfgdir/mihomo.yaml.tmpl"
	fi
	[ -z "${PX_CONFIG:-}" ] || say "note: PX_CONFIG is set, so px reads $PX_CONFIG instead"

	dir_phys=$(cd -P "$dir" && pwd -P) || die "cannot enter $dir"
	for name do
		if ! links_to_px "$dir/$name"; then
			ln -s px "$dir/$name" || die "cannot create $dir/$name"
		fi
		say "linked $dir/$name -> px: needs $(table "$name") with bin = the real program"
	done

	case :$PATH: in
	*:"$dir":* | *:"$dir"/:*)
		first=$(command -v px)
		[ "$first" = "$dir/px" ] || say "note: $first comes first in PATH"
		;;
	*) say "note: $dir is not in PATH" ;;
	esac
}

main "$@"
