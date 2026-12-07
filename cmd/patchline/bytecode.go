package main

import (
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"patchline/internal/bytecode"
)

// defines collects repeated -define K=V flags.
type defines []string

func (d *defines) String() string { return strings.Join(*d, " ") }
func (d *defines) Set(v string) error {
	if k, _, ok := strings.Cut(v, "="); !ok || k == "" {
		return errors.New("expected KEY=VALUE")
	}
	*d = append(*d, v)
	return nil
}

func toolchain(flutter string) (*bytecode.Toolchain, error) {
	if flutter == "" {
		flutter = os.Getenv("PATCHLINE_FLUTTER")
	}
	t, err := bytecode.New(flutter, os.Getenv("PATCHLINE_CACHE"))
	if err != nil {
		return nil, err
	}
	t.Log = os.Stderr
	return t, nil
}

// bytecodeHost builds what bytecode patches are compiled against, and
// optionally an Android APK that runs on the interpreter engine.
func bytecodeHost(args []string) error {
	fs := flag.NewFlagSet("bytecode host", flag.ContinueOnError)
	source := fs.String("source", ".", "the Flutter app")
	out := fs.String("out", "", "directory to write the host files to; keep it with the release")
	flutter := fs.String("flutter", "", "Flutter SDK to build with (default $PATCHLINE_FLUTTER)")
	apk := fs.String("android-apk", "", "also build an Android APK on the interpreter engine, to this file")
	arch := fs.String("arch", "arm64", "architecture of -android-apk: arm64 or x64")
	var defs defines
	fs.Var(&defs, "define", "KEY=VALUE, as given to flutter's --dart-define (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *out == "" {
		return errors.New("-out is required")
	}
	t, err := toolchain(*flutter)
	if err != nil {
		return err
	}
	host, err := t.BuildHost(*source, *out, defs)
	if err != nil {
		return err
	}
	fmt.Printf("host for %s %s written to %s\n", host.Package, host.Version, host.Dir)
	if *apk != "" {
		if err := t.AndroidAPK(host, *source, *arch, *apk); err != nil {
			return err
		}
		fmt.Printf("APK written to %s\n", *apk)
		return nil
	}
	fmt.Printf("build the app itself with the interpreter engine and:\n  --extra-front-end-options=%s\n", host.FrontendOptions())
	return nil
}

// bytecodeModule compiles the app's current source into a patch.
func bytecodeModule(args []string) error {
	fs := flag.NewFlagSet("bytecode module", flag.ContinueOnError)
	source := fs.String("source", ".", "the Flutter app, with the changes to ship")
	hostDir := fs.String("host", "", "host directory of the release being patched")
	out := fs.String("out", "", "file to write the patch to")
	flutter := fs.String("flutter", "", "Flutter SDK the release was built with (default $PATCHLINE_FLUTTER)")
	var defs defines
	fs.Var(&defs, "define", "KEY=VALUE for the app's own code; default: the host's values (repeatable)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *hostDir == "" || *out == "" {
		return errors.New("-host and -out are required")
	}
	t, err := toolchain(*flutter)
	if err != nil {
		return err
	}
	host, err := bytecode.LoadHost(*hostDir)
	if err != nil {
		return err
	}
	var override []string
	if len(defs) > 0 {
		override = defs
	}
	if err := t.BuildModule(host, *source, *out, override); err != nil {
		return err
	}
	info, err := os.Stat(*out)
	if err != nil {
		return err
	}
	fmt.Printf("patch for %s %s written to %s (%d bytes)\n", host.Package, host.Version, *out, info.Size())
	return nil
}
