package facts

// Probes are Go-coded privilege-escalation enumerators (the linPEAS side).
// Each returns one value per attack vector found, already phrased as a chain
// ("who → what → how"). They plug into the declarative engine through
// `source: {type: probe, key: <name>}` so metadata, i18n, MITRE, compliance,
// references and reporting stay in YAML.
//
// Probes must not call Store.Collect (they are registered from it).
var probes map[string]func(*Store) Result

func init() {
	probes = map[string]func(*Store) Result{
		"sudo_vectors":    (*Store).probeSudo,
		"capabilities":    (*Store).probeCaps,
		"suid_unusual":    (*Store).probeSUIDUnusual,
		"cron":            (*Store).probeCron,
		"systemd":         (*Store).probeSystemd,
		"systemd_files":   (*Store).probeSystemdFiles,
		"launchd":         (*Store).probeLaunchd,
		"path_hijack":     (*Store).probePath,
		"critical_files":  (*Store).probeCriticalFiles,
		"root_processes":  (*Store).probeRootProcs,
		"nfs":             (*Store).probeNFS,
		"groups":          (*Store).probeGroups,
		"runtime_sockets": (*Store).probeSockets,
		"cve":             (*Store).probeCVE,
		"container":       (*Store).probeContainer,
		"cred_history":    (*Store).probeCredHistory,
		"cred_files":      (*Store).probeCredFiles,
		"cred_keys":       (*Store).probeCredKeys,
		"cred_backups":    (*Store).probeCredBackups,
	}
}

// ProbeNames lists registered probes (used by validation).
func ProbeNames() map[string]bool {
	m := map[string]bool{}
	for k := range probes {
		m[k] = true
	}
	return m
}
