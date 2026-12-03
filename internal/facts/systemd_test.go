package facts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeFS simulates Ubuntu: /var/log is root:syslog 0775 (non-sticky), so any
// file in it is replaceable by group syslog; /opt/app is group-writable by devs.
func fakeMod(p string) (string, string) {
	switch {
	case strings.HasPrefix(p, "/var/log/"):
		return p + " replaceable (parent dir writable by group syslog)", "group:syslog"
	case strings.HasPrefix(p, "/opt/app/"):
		return p + " writable by group devs", "group:devs"
	}
	return "", ""
}

func fakeHumans(node string) (bool, string) {
	switch node {
	case "group:syslog":
		return false, "syslog: syslog"
	case "group:devs":
		return true, "devs: alice"
	}
	return true, node
}

func TestSystemdOutputFileIsNotCritical(t *testing.T) {
	u := unitInfo{Name: "gpu-manager.service", LoadState: "loaded", UnitFileState: "enabled", ActiveState: "inactive",
		Execs: []execCmd{{Path: "/usr/bin/gpu-manager", Argv: []string{"/usr/bin/gpu-manager", "--log", "/var/log/gpu-manager.log"}}}}
	a := classifyUnits([]unitInfo{u}, fakeMod, fakeHumans)
	if len(a.Exec) != 0 {
		t.Fatalf("output file must not be exec class (critical): %+v", a.Exec)
	}
	if len(a.Files) != 1 || !a.Files[0].LowRisk || !strings.Contains(a.Files[0].Text, "syslog") {
		t.Fatalf("want one low-risk file finding naming the system-only group: %+v", a.Files)
	}
}

func TestSystemdLogArgumentWithEquals(t *testing.T) {
	u := unitInfo{Name: "x.service", LoadState: "loaded",
		Execs: []execCmd{{Path: "/usr/sbin/x", Argv: []string{"/usr/sbin/x", "--log=/var/log/x.log"}}}}
	a := classifyUnits([]unitInfo{u}, fakeMod, fakeHumans)
	if len(a.Exec) != 0 || len(a.Files) != 1 || !strings.Contains(a.Files[0].Text, "/var/log/x.log") {
		t.Fatalf("--log=/var/log/x.log must be file class: exec=%+v files=%+v", a.Exec, a.Files)
	}
}

func TestSystemdShellRedirectIsFileClass(t *testing.T) {
	// Same as `systemctl show` flattens: argv[]=/bin/sh -c dmesg > /var/log/dmesg
	for _, argv := range [][]string{
		{"/bin/sh", "-c", "dmesg > /var/log/dmesg"},
		{"/bin/sh", "-c", "dmesg", ">", "/var/log/dmesg"},
	} {
		u := unitInfo{Name: "dmesg.service", LoadState: "loaded", Execs: []execCmd{{Path: "/bin/sh", Argv: argv}}}
		a := classifyUnits([]unitInfo{u}, fakeMod, fakeHumans)
		if len(a.Exec) != 0 || len(a.Files) != 1 {
			t.Fatalf("%q: redirection target must be file class: exec=%+v files=%+v", argv, a.Exec, a.Files)
		}
	}
}

func TestSystemdWritableExecStartIsCritical(t *testing.T) {
	for _, e := range []execCmd{
		{Path: "/opt/app/run", Argv: []string{"/opt/app/run", "--serve"}},
		{Path: "/bin/bash", Argv: []string{"/bin/bash", "-e", "/opt/app/start.sh"}},     // interpreted script
		{Path: "/bin/sh", Argv: []string{"/bin/sh", "-c", "/opt/app/run --x; echo ok"}}, // first command of sh -c
	} {
		u := unitInfo{Name: "app.service", LoadState: "loaded", UnitFileState: "enabled", Execs: []execCmd{e}}
		a := classifyUnits([]unitInfo{u}, fakeMod, fakeHumans)
		if len(a.Exec) != 1 || !strings.Contains(a.Exec[0].Text, "/opt/app/") {
			t.Fatalf("%v: writable executable must be exec class: %+v", e.Argv, a.Exec)
		}
	}
}

func TestSystemdSkipsMaskedDisabledAndNonRoot(t *testing.T) {
	e := []execCmd{{Path: "/opt/app/run", Argv: []string{"/opt/app/run"}}}
	units := []unitInfo{
		{Name: "a.service", LoadState: "masked", UnitFileState: "masked", Fragment: "/dev/null", Execs: e},
		{Name: "b.service", LoadState: "loaded", UnitFileState: "disabled", ActiveState: "inactive", Execs: e},
		{Name: "c.service", LoadState: "loaded", User: "www-data", Execs: e},
		{Name: "d.service", LoadState: "not-found", Execs: e},
	}
	if a := classifyUnits(units, fakeMod, fakeHumans); len(a.Exec)+len(a.Files) != 0 {
		t.Fatalf("masked/disabled/non-root units must not be reported: %+v", a)
	}
}

func TestUnitsFromFilesPrecedenceMaskAndDropins(t *testing.T) {
	root := t.TempDir()
	etc, lib := filepath.Join(root, "etc"), filepath.Join(root, "lib")
	for _, d := range []string{etc, lib, filepath.Join(etc, "svc.service.d")} {
		os.MkdirAll(d, 0o755)
	}
	write := func(p, s string) { os.WriteFile(p, []byte(s), 0o644) }
	write(filepath.Join(lib, "dmesg.service"), "[Service]\nExecStart=/bin/sh -c 'dmesg > /var/log/dmesg'\n")
	os.Symlink("/dev/null", filepath.Join(etc, "dmesg.service")) // systemctl mask
	write(filepath.Join(lib, "svc.service"), "[Service]\nExecStart=/usr/bin/old\nUser=svc\n")
	write(filepath.Join(etc, "svc.service.d", "override.conf"), "[Service]\nExecStart=\nExecStart=-/opt/app/new --log=/var/log/new.log\nUser=root\n")

	units := unitsFromFiles([]string{etc, lib})
	by := map[string]unitInfo{}
	for _, u := range units {
		by[u.Name] = u
	}
	if by["dmesg.service"].LoadState != "masked" {
		t.Fatalf("mask in /etc must win over /lib: %+v", by["dmesg.service"])
	}
	svc := by["svc.service"]
	if len(svc.Execs) != 1 || svc.Execs[0].Path != "/opt/app/new" || svc.User != "root" || len(svc.DropIns) != 1 {
		t.Fatalf("drop-in must reset ExecStart and override User: %+v", svc)
	}
	a := classifyUnits(units, fakeMod, fakeHumans)
	if len(a.Exec) != 1 || len(a.Files) != 1 {
		t.Fatalf("want exec /opt/app/new and file /var/log/new.log, masked dmesg ignored: %+v", a)
	}
	for _, f := range append(a.Exec, a.Files...) {
		if strings.Contains(f.Text, "dmesg") {
			t.Fatalf("masked unit reported: %s", f.Text)
		}
	}
}

func TestParseSystemctlShow(t *testing.T) {
	out := `Id=gpu-manager.service
LoadState=loaded
UnitFileState=enabled
ActiveState=inactive
FragmentPath=/usr/lib/systemd/system/gpu-manager.service
DropInPaths=
User=
ExecStart={ path=/usr/bin/gpu-manager ; argv[]=/usr/bin/gpu-manager --log /var/log/gpu-manager.log ; ignore_errors=no ; start_time=[n/a] ; stop_time=[n/a] ; pid=0 ; code=(null) ; status=0/0 }

Id=dmesg.service
LoadState=masked
UnitFileState=masked
ActiveState=inactive
FragmentPath=/dev/null
DropInPaths=
User=
ExecStart=
`
	us := parseSystemctlShow(out)
	if len(us) != 2 || us[0].Execs[0].Path != "/usr/bin/gpu-manager" || len(us[0].Execs[0].Argv) != 3 || us[1].LoadState != "masked" {
		t.Fatalf("bad parse: %+v", us)
	}
	if a := classifyUnits(us, fakeMod, fakeHumans); len(a.Exec) != 0 || len(a.Files) != 1 {
		t.Fatalf("want only the gpu-manager log as file class: %+v", a)
	}
}

func TestSystemdProbesSeverityAndGraph(t *testing.T) {
	low := unitInfo{Name: "gpu-manager.service", LoadState: "loaded",
		Execs: []execCmd{{Path: "/usr/bin/gpu-manager", Argv: []string{"/usr/bin/gpu-manager", "--log", "/var/log/gpu-manager.log"}}}}
	s := NewStore()
	s.OS = "linux"
	s.sdOnce.Do(func() { s.sd = classifyUnits([]unitInfo{low}, fakeMod, fakeHumans) })
	if r := s.probeSystemd(); len(r.Values) != 0 {
		t.Fatalf("PE-SYSD-001 must pass: %v", r.Values)
	}
	r := s.probeSystemdFiles()
	if len(r.Values) != 1 || r.Severity != "low" {
		t.Fatalf("system-only writer ⇒ PE-SYSD-002 low: %+v", r)
	}
	if len(s.Edges()) != 0 {
		t.Fatalf("low-risk file findings must not create graph edges: %+v", s.Edges())
	}

	human := unitInfo{Name: "app.service", LoadState: "loaded",
		Execs: []execCmd{{Path: "/usr/bin/app", Argv: []string{"/usr/bin/app", "--out", "/opt/app/out.log"}}}}
	s = NewStore()
	s.OS = "linux"
	s.sdOnce.Do(func() { s.sd = classifyUnits([]unitInfo{human}, fakeMod, fakeHumans) })
	r = s.probeSystemdFiles()
	if len(r.Values) != 1 || r.Severity != "" {
		t.Fatalf("human writer ⇒ PE-SYSD-002 keeps medium: %+v", r)
	}
	if e := s.Edges(); len(e) != 1 || !e[0].Possible {
		t.Fatalf("file-class edge must be conditional (possible): %+v", e)
	}
}
