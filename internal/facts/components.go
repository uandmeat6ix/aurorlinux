package facts

import "os/exec"

func anyInstalled(names ...string) bool {
	for _, n := range names {
		if n[0] == '/' {
			if exists(n) {
				return true
			}
			continue
		}
		if _, err := exec.LookPath(n); err == nil {
			return true
		}
	}
	return false
}

// IntrusionSoftware reports whether an IDS/IPS or integrity tool is installed
// (Lynis "Intrusion software" component).
func (s *Store) IntrusionSoftware() bool {
	return anyInstalled("fail2ban-client", "aide", "tripwire", "ossec-control", "wazuh-control",
		"/var/ossec/bin/wazuh-control", "/var/ossec/bin/ossec-control", "snort", "suricata", "samhain", "crowdsec")
}

// MalwareScanner reports whether a malware scanner is installed (Lynis
// "Malware scanner" component). macOS ships XProtect.
func (s *Store) MalwareScanner() bool {
	if s.OS == "darwin" && exists("/Library/Apple/System/Library/CoreServices/XProtect.bundle") {
		return true
	}
	return anyInstalled("clamscan", "clamdscan", "rkhunter", "chkrootkit", "maldet",
		"/opt/sophos-spl/bin/sophos_threat_detector", "/opt/microsoft/mdatp/sbin/wdavdaemonclient", "mdatp", "falcon-sensor")
}
