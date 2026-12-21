import Lake
open Lake DSL System

package configguard where
  version := v!"0.3.0"
  leanOptions := #[⟨`autoImplicit, false⟩, ⟨`relaxedAutoImplicit, false⟩]

/-- The verified engine. It has no dependencies besides Lean itself. -/
@[default_target]
lean_lib ConfigGuard

@[default_target]
lean_exe configguard where
  root := `Main

/-- The HTTP service around the engine. -/
lean_lib Server

target pg.o pkg : FilePath := do
  let source ← inputTextFile (pkg.dir / "native" / "pg.c")
  let includes := #["-I", (← getLeanIncludeDir).toString, "-I", "/usr/include/postgresql"]
  buildO (pkg.buildDir / "native" / "pg.o") source includes
    #["-fPIC", "-O2", "-std=c11", "-Wall", "-Wextra", "-Werror", "-D_FORTIFY_SOURCE=2",
      "-fstack-protector-strong"] "cc"

extern_lib libconfigguardpg pkg := do
  buildStaticLib (pkg.staticLibDir / nameToStaticLib "configguardpg") #[← pg.o.fetch]

lean_exe «configguard-server» where
  root := `ServerMain
  -- Named by path because adding the system directory to the search path would mix two versions of
  -- glibc. The symbols that libpq needs from the newer one are resolved at run time.
  moreLinkArgs := #["/usr/lib/x86_64-linux-gnu/libpq.so", "-Wl,--allow-shlib-undefined"]

lean_lib Tests where
  globs := #[.submodules `Tests]

lean_exe tests where
  root := `Tests.Main
