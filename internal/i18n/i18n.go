// Package i18n provides English/Spanish strings. Spanish is enabled with --esp.
package i18n

import (
	"encoding/json"
	"fmt"

	"gopkg.in/yaml.v3"
)

// Lang is the active language: "en" (default) or "es".
var Lang = "en"

// Text is a localized string. In YAML it accepts either a plain scalar
// (treated as English) or a mapping like {en: "...", es: "..."}.
type Text map[string]string

func (t *Text) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*t = Text{"en": n.Value}
		return nil
	}
	m := map[string]string{}
	if err := n.Decode(&m); err != nil {
		return err
	}
	*t = m
	return nil
}

// String returns the text in the active language, falling back to English.
func (t Text) String() string {
	if v := t[Lang]; v != "" {
		return v
	}
	if v := t["en"]; v != "" {
		return v
	}
	for _, v := range t {
		return v
	}
	return ""
}

func (t Text) MarshalJSON() ([]byte, error) { return json.Marshal(t.String()) }

// UnmarshalJSON reads back a saved (already localized) report string.
func (t *Text) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		m := map[string]string{}
		if err2 := json.Unmarshal(b, &m); err2 != nil {
			return err
		}
		*t = m
		return nil
	}
	*t = Text{"en": s}
	return nil
}

// T returns the UI message for key in the active language.
func T(key string, args ...any) string {
	m, ok := msgs[key]
	if !ok {
		return key
	}
	s := m[0]
	if Lang == "es" && m[1] != "" {
		s = m[1]
	}
	if len(args) > 0 {
		return fmt.Sprintf(s, args...)
	}
	return s
}

var msgs = map[string][2]string{
	"subtitle":       {"Linux & macOS security audit · hardening · attack paths · compliance", "Auditoría de seguridad Linux y macOS · hardening · rutas de ataque · cumplimiento"},
	"host":           {"Host", "Equipo"},
	"os":             {"OS", "SO"},
	"kernel":         {"Kernel", "Kernel"},
	"user":           {"User", "Usuario"},
	"root":           {"root", "root"},
	"nonroot":        {"non-root (limited coverage, run with sudo)", "sin privilegios (cobertura limitada, ejecuta con sudo)"},
	"running":        {"Running %d checks with %d workers...", "Ejecutando %d controles con %d workers..."},
	"score":          {"Hardening score", "Puntuación de hardening"},
	"attack_paths":   {"Attack paths (privilege escalation / lateral movement / persistence)", "Rutas de ataque (escalada de privilegios / movimiento lateral / persistencia)"},
	"attack_none":    {"No exploitable attack paths detected among the evaluated checks.", "No se detectaron rutas de ataque explotables en los controles evaluados."},
	"findings":       {"Findings", "Hallazgos"},
	"evidence":       {"evidence", "evidencia"},
	"fix":            {"recommendation", "recomendación"},
	"refs_more":      {"+%d MITRE ATT&CK / NIST links in the detailed view (-d or show)", "+%d enlaces MITRE ATT&CK / NIST en la vista detallada (-d o show)"},
	"reason":         {"reason", "motivo"},
	"compliance":     {"Compliance impact (controls with failures)", "Impacto en cumplimiento (controles con fallas)"},
	"skipped":        {"Skipped", "Omitidos"},
	"passed_hidden":  {"%d passed checks hidden (use -v to show them)", "%d controles aprobados ocultos (usa -v para verlos)"},
	"no_fail":        {"No failures. Nice.", "Sin fallas. Bien hecho."},
	"drift":          {"Drift vs baseline", "Cambios respecto a la línea base"},
	"drift_new":      {"New failures", "Nuevas fallas"},
	"drift_fixed":    {"Fixed", "Corregidos"},
	"drift_none":     {"No changes", "Sin cambios"},
	"needs_root":     {"requires root privileges", "requiere privilegios de root"},
	"not_installed":  {"not installed: %s", "no instalado: %s"},
	"not_applicable": {"not applicable on this platform", "no aplica en esta plataforma"},
	"value_missing":  {"value not present", "valor no presente"},
	"written":        {"Report written: %s", "Reporte generado: %s"},
	"cap_note":       {"raw %d, capped at %d: %s — %s", "bruto %d, limitado a %d: %s — %s"},
	"paths_note":     {"%d (%d exposed, %d conditional)", "%d (%d expuestas, %d condicionales)"},
	"ly_hcap":        {"Index cap", "Tope del índice"},
	"cap_reason":     {"failed critical check (direct route to compromise)", "test crítico fallido (ruta directa al compromiso)"},
	"ai_written":     {"AI prompt written (paste or attach it to an AI assistant to get the fix commands): %s", "Prompt para IA generado (pégalo o adjúntalo en un asistente de IA para obtener los comandos de corrección): %s"},
	"fix_written":    {"Remediation script written (REVIEW before running): %s", "Script de remediación generado (REVÍSALO antes de ejecutarlo): %s"},
	"duration":       {"Completed in %s", "Completado en %s"},
	"loaded":         {"%d checks loaded (%d apply to %s)", "%d controles cargados (%d aplican a %s)"},
	"no_checks":      {"No checks match the given filters.", "Ningún control coincide con los filtros indicados."},
	"err_baseline":   {"cannot read baseline: %v", "no se pudo leer la línea base: %v"},
	"err_report":     {"cannot read report %s: %v", "no se pudo leer el reporte %s: %v"},
	"cond_unmet":     {"not applicable: %s", "no aplica: %s"},
	"mitre":          {"MITRE ATT&CK", "MITRE ATT&CK"},
	"compliance_s":   {"compliance", "cumplimiento"},
	"script_s":       {"fix script", "script de corrección"},
	"refs_s":         {"references", "referencias"},
	"report_of":      {"Report of %s · %s · generated %s", "Reporte de %s · %s · generado %s"},
	"filtered":       {"Showing %d of %d findings (filtered)", "Mostrando %d de %d hallazgos (filtrado)"},
	"view_hint":      {"View it later on this server with:  aurorlinux show %s%s", "Revísalo después en este servidor con:  aurorlinux show %s%s"},

	// Lens / host
	"lens":      {"Lens", "Perspectiva"},
	"lens_user": {"%s (uid %d) — how can this user become root?", "%s (uid %d) — ¿cómo puede este usuario llegar a root?"},
	"lens_root": {"root — full hardening audit + what unprivileged users can abuse", "root — auditoría completa + qué pueden abusar los usuarios sin privilegios"},
	"container": {"Container", "Contenedor"},

	// Evidence: who can modify
	"ev_more":         {"… +%d more (aurorlinux show <report.json> -id %s)", "… +%d más (aurorlinux show <reporte.json> -id %s)"},
	"ev_you":          {"you (%s)", "tú (%s)"},
	"ev_everyone":     {"everyone", "todos"},
	"ev_group":        {"group %s", "grupo %s"},
	"ev_user":         {"user %s", "usuario %s"},
	"ev_writable":     {"%s writable by %s", "%s escribible por %s"},
	"ev_dir_writable": {"%s replaceable (parent dir writable by %s)", "%s reemplazable (directorio padre escribible por %s)"},

	// sudo
	"sv_all_nopw": {"any command as %s WITHOUT password (sudo -i)", "cualquier comando como %s SIN contraseña (sudo -i)"},
	"sv_all_pw":   {"any command as %s (needs the user's password)", "cualquier comando como %s (requiere la contraseña del usuario)"},
	"sv_gtfo":     {"%s escapes to a shell (GTFOBins)", "%s permite escapar a una shell (GTFOBins)"},
	"sv_relative": {"relative command without secure_path: PATH hijack", "comando relativo sin secure_path: secuestro de PATH"},
	"sv_wildcard": {"wildcard in arguments: argument injection", "comodín en argumentos: inyección de argumentos"},
	"sv_setenv":   {"SETENV: caller controls LD_PRELOAD/PYTHONPATH", "SETENV: quien ejecuta controla LD_PRELOAD/PYTHONPATH"},
	"sv_preload":  {"Defaults env_keep %s: any allowed sudo command loads an attacker library as root", "Defaults env_keep %s: cualquier comando sudo permitido carga una librería del atacante como root"},
	"sudo_pw":     {"sudo rules cannot be listed without the user's password (run with sudo for full coverage)", "no se pueden listar las reglas sudo sin la contraseña del usuario (ejecuta con sudo para cobertura completa)"},
	"cap_gtfo":    {"%s can use it to become root (GTFOBins capabilities)", "%s permite usarla para obtener root (GTFOBins capabilities)"},

	// cron / systemd / launchd / PATH / files / processes
	"cr_tab":      {"crontab %s writable by %s ⇒ add a job as root", "crontab %s escribible por %s ⇒ agregar una tarea como root"},
	"cr_job":      {"cron %s runs as %s: %s ⇒ code execution as %[2]s", "cron %s se ejecuta como %s: %s ⇒ ejecución de código como %[2]s"},
	"cr_path":     {"cron %s runs as %s the relative command %q; PATH dir %s writable by %s ⇒ hijack", "cron %s ejecuta como %s el comando relativo %q; el directorio del PATH %s es escribible por %s ⇒ secuestro"},
	"cr_wild":     {"cron %s (as %s) uses a wildcard with tar/chown/rsync: %s ⇒ argument injection", "cron %s (como %s) usa comodín con tar/chown/rsync: %s ⇒ inyección de argumentos"},
	"cr_dir":      {"%s writable by %s ⇒ drop a script that root runs", "%s escribible por %s ⇒ dejar un script que root ejecutará"},
	"cr_part":     {"%s writable by %s ⇒ runs as root via run-parts", "%s escribible por %s ⇒ se ejecuta como root vía run-parts"},
	"sd_dir":      {"systemd dir %s writable by %s ⇒ create a root service", "directorio systemd %s escribible por %s ⇒ crear un servicio como root"},
	"sd_unit":     {"unit %s writable by %s ⇒ change ExecStart to run as root", "unidad %s escribible por %s ⇒ cambiar ExecStart para ejecutar como root"},
	"sd_exec":     {"service %s (root): executable %s ⇒ code execution as root on (re)start", "servicio %s (root): ejecutable %s ⇒ ejecución de código como root al (re)iniciar"},
	"sd_file":     {"service %s (root) uses file %s ⇒ a symlink there makes root overwrite or read another file on (re)start (no direct code execution)", "servicio %s (root) usa el archivo %s ⇒ un symlink ahí hace que root sobrescriba o lea otro archivo al (re)iniciar (sin ejecución directa de código)"},
	"sd_file_sys": {"[low risk: only system accounts without login can write it — %s]", "[riesgo bajo: solo cuentas de sistema sin login pueden escribirlo — %s]"},
	"ld_dir":      {"%s writable by %s ⇒ install a root LaunchDaemon", "%s escribible por %s ⇒ instalar un LaunchDaemon como root"},
	"ld_plist":    {"%s writable by %s ⇒ change the program run as root", "%s escribible por %s ⇒ cambiar el programa que root ejecuta"},
	"ld_exec":     {"LaunchDaemon %s (root): %s ⇒ code execution as root", "LaunchDaemon %s (root): %s ⇒ ejecución de código como root"},
	"ph_dir":      {"%s (in root/sudo PATH) writable by %s ⇒ plant a binary root will run", "%s (en el PATH de root/sudo) escribible por %s ⇒ plantar un binario que root ejecutará"},
	"cf_write":    {"%s writable by %s", "%s escribible por %s"},
	"cf_read":     {"%s readable by %s", "%s legible por %s"},
	"rp":          {"PID %s %s (root): %s ⇒ replace and wait for restart", "PID %s %s (root): %s ⇒ reemplazar y esperar el reinicio"},
	"nfs":         {"export with no_root_squash: %s ⇒ remote root creates SUID files", "export con no_root_squash: %s ⇒ root remoto crea archivos SUID"},
	"sock":        {"%s writable by %s ⇒ start a privileged container mounting / (root)", "%s escribible por %s ⇒ iniciar un contenedor privilegiado montando / (root)"},

	"gr_member":   {"%s ∈ %s ⇒ %s", "%s ∈ %s ⇒ %s"},
	"gh_docker":   {"root-equivalent: docker run -v /:/mnt --rm -it alpine chroot /mnt sh", "equivalente a root: docker run -v /:/mnt --rm -it alpine chroot /mnt sh"},
	"gh_lxd":      {"root-equivalent: privileged container with host / mounted", "equivalente a root: contenedor privilegiado con / del host montado"},
	"gh_lxc":      {"root-equivalent: privileged container with host / mounted", "equivalente a root: contenedor privilegiado con / del host montado"},
	"gh_libvirt":  {"root-equivalent: VM with the host disk attached", "equivalente a root: VM con el disco del host"},
	"gh_disk":     {"root-equivalent: raw disk access (debugfs) reads/writes any file", "equivalente a root: acceso crudo al disco (debugfs) lee/escribe cualquier archivo"},
	"gh_microk8s": {"root-equivalent: privileged pod via microk8s kubectl", "equivalente a root: pod privilegiado vía microk8s kubectl"},
	"gh_shadow":   {"reads /etc/shadow hashes ⇒ offline cracking", "lee los hashes de /etc/shadow ⇒ crackeo offline"},
	"gh_adm":      {"reads /var/log (tokens/credentials in logs)", "lee /var/log (tokens/credenciales en logs)"},
	"gh_video":    {"captures the screen/framebuffer of logged-in users", "captura la pantalla/framebuffer de usuarios conectados"},
	"gh_root":     {"modifies files group-writable by group root", "modifica archivos escribibles por el grupo root"},

	// CVE
	"cve_pre_userns": {"unprivileged user namespaces enabled", "user namespaces sin privilegios habilitados"},
	"cve_pre_pkexec": {"%s is SUID", "%s es SUID"},
	"cve_pre_rule":   {"rule: %s", "regla: %s"},
	"cve_verify":     {"version-based match: confirm with your distro advisory (installed: %s)", "coincidencia por versión: confírmalo con el aviso de tu distribución (instalado: %s)"},
	"cve_verify_k":   {"version-based match: distro kernels backport fixes, confirm with the vendor advisory (build: %s)", "coincidencia por versión: los kernels de distribución aplican parches sin cambiar versión, confírmalo con el aviso del proveedor (build: %s)"},

	// credentials / files
	"redacted":     {"redacted, %d chars", "redactado, %d caracteres"},
	"key_plain":    {"NOT passphrase-protected", "SIN passphrase"},
	"key_enc":      {"passphrase-protected (crackable offline)", "con passphrase (crackeable offline)"},
	"key_found":    {"%s — private key %s, owner %s", "%s — llave privada %s, propietario %s"},
	"backup_found": {"%s — sensitive backup/dump readable (owner %s, %d bytes)", "%s — respaldo/volcado sensible legible (propietario %s, %d bytes)"},
	"suid_unusual": {"%s (%s, owner %s)", "%s (%s, propietario %s)"},

	// containers
	"not_container": {"not running inside a container", "no se está ejecutando dentro de un contenedor"},
	"ct_priv":       {"privileged %s container (all capabilities) ⇒ mount host disk / load modules", "contenedor %s privilegiado (todas las capabilities) ⇒ montar el disco del host / cargar módulos"},
	"ct_caps":       {"dangerous capabilities in container: %s", "capabilities peligrosas en el contenedor: %s"},
	"ct_sock":       {"runtime socket %s mounted and writable ⇒ spawn a privileged container on the host", "socket del runtime %s montado y escribible ⇒ crear un contenedor privilegiado en el host"},
	"ct_mount":      {"host block device %s mounted rw at %s", "dispositivo de bloque del host %s montado rw en %s"},
	"ct_cgroup":     {"cgroup v1 mounted rw ⇒ release_agent escape", "cgroup v1 montado rw ⇒ escape vía release_agent"},
	"ct_core":       {"/proc/sys/kernel/core_pattern writable ⇒ host code execution", "/proc/sys/kernel/core_pattern escribible ⇒ ejecución de código en el host"},
	"ct_k8s":        {"Kubernetes service-account token readable (%s) ⇒ check RBAC: kubectl auth can-i --list", "token de service account de Kubernetes legible (%s) ⇒ revisa RBAC: kubectl auth can-i --list"},
	"ct_seccomp":    {"no seccomp filter applied", "sin filtro seccomp aplicado"},

	// Lynis-style console (status words follow db/languages/en of Lynis)
	"st_ok":         {"OK", "OK"},
	"st_warning":    {"WARNING", "ADVERTENCIA"},
	"st_suggestion": {"SUGGESTION", "SUGERENCIA"},
	"st_skipped":    {"SKIPPED", "OMITIDO"},
	"st_error":      {"ERROR", "ERROR"},
	"st_done":       {"DONE", "HECHO"},

	"ly_b1":          {"AurorLinux only enumerates: it never runs exploits or changes the system.", "AurorLinux solo enumera: nunca ejecuta exploits ni modifica el sistema."},
	"ly_b2":          {"Hardening audit (Lynis-style) + privilege escalation (linPEAS-style)", "Auditoría de hardening (estilo Lynis) + escalada de privilegios (estilo linPEAS)"},
	"ly_b3":          {"+ compliance mapping (ISO 27001, NIST 800-53, NIST CSF, MITRE ATT&CK).", "+ mapeo de cumplimiento (ISO 27001, NIST 800-53, NIST CSF, MITRE ATT&CK)."},
	"ly_b4":          {"Use only on systems you are authorized to audit.", "Úsalo solo en sistemas que estés autorizado a auditar."},
	"ly_np1":         {"Running as %s: privilege-escalation lens (how can this user become root?).", "Ejecutando como %s: perspectiva de escalada (¿cómo llega este usuario a root?)."},
	"ly_np2":         {"Some tests need root and will be skipped; run with sudo for a full audit.", "Algunos tests requieren root y se omitirán; ejecuta con sudo para una auditoría completa."},
	"ly_author":      {"author:", "autor:"},
	"ly_init":        {"Initializing program", "Inicializando programa"},
	"ly_detect_os":   {"Detecting OS...", "Detectando sistema operativo..."},
	"ly_load_checks": {"Loading checks (%d)...", "Cargando controles (%d)..."},
	"ly_pv":          {"Program version", "Versión del programa"},
	"ly_os":          {"Operating system", "Sistema operativo"},
	"ly_kernel":      {"Kernel version", "Versión del kernel"},
	"ly_host":        {"Hostname", "Nombre del equipo"},
	"ly_lens":        {"Perspective", "Perspectiva"},
	"ly_container":   {"Container", "Contenedor"},
	"ly_tests":       {"Tests to perform", "Tests a ejecutar"},
	"ly_log":         {"Log file", "Archivo de log"},
	"ly_report":      {"Report file", "Archivo de reporte"},
	"ly_press":       {"Press [ENTER] to continue, or [CTRL]+C to stop", "Presiona [ENTER] para continuar, o [CTRL]+C para detener"},

	"sec_frameworks": {"Security frameworks", "Frameworks de seguridad"},
	"sec_boot":       {"Boot and services", "Arranque y servicios"},
	"sec_fs":         {"File systems", "Sistemas de archivos"},
	"sec_storage":    {"Storage", "Almacenamiento"},
	"sec_web":        {"Software: webserver", "Software: servidor web"},
	"sec_snmp":       {"SNMP Support", "Soporte SNMP"},
	"sec_db":         {"Databases", "Bases de datos"},
	"sec_php":        {"PHP", "PHP"},
	"sec_banners":    {"Banners and identification", "Banners e identificación"},
	"sec_time":       {"Time and Synchronization", "Hora y sincronización"},
	"sec_integrity":  {"Software: file integrity", "Software: integridad de archivos"},
	"sec_malware":    {"Software: Malware", "Software: antimalware"},
	"sec_homes":      {"Home directories", "Directorios personales"},
	"sec_users":      {"Users, Groups and Authentication", "Usuarios, grupos y autenticación"},
	"sec_perms":      {"File Permissions", "Permisos de archivos"},
	"sec_network":    {"Networking", "Redes"},
	"sec_ssh":        {"SSH Support", "Soporte SSH"},
	"sec_logging":    {"Logging and files", "Registros y archivos"},
	"sec_packages":   {"Ports and packages", "Puertos y paquetes"},
	"sec_crypto":     {"Cryptography", "Criptografía"},
	"sec_kernel":     {"Kernel Hardening", "Hardening del kernel"},
	"sec_privesc":    {"Privilege escalation (linPEAS-style)", "Escalada de privilegios (estilo linPEAS)"},
	"sec_creds":      {"Credentials", "Credenciales"},

	"ly_results":         {"Results", "Resultados"},
	"ly_no_warn":         {"Great, no warnings", "Excelente, sin advertencias"},
	"ly_no_sugg":         {"No suggestions", "Sin sugerencias"},
	"ly_warnings":        {"Warnings", "Advertencias"},
	"ly_suggestions":     {"Suggestions", "Sugerencias"},
	"ly_details":         {"Details", "Detalles"},
	"ly_solution":        {"Solution", "Solución"},
	"ly_related":         {"Related resources", "Recursos relacionados"},
	"ly_article":         {"Article", "Artículo"},
	"ly_more":            {"… +%d more (aurorlinux show details %s)", "… +%d más (aurorlinux show details %s)"},
	"ly_followup":        {"Follow-up", "Seguimiento"},
	"ly_fu_details":      {"Show details of a test (aurorlinux show details TEST-ID)", "Ver detalles de un test (aurorlinux show details TEST-ID)"},
	"ly_fu_log":          {"Check the logfile for all details (less %s)", "Revisa el log con todos los detalles (less %s)"},
	"ly_fu_show":         {"Browse the full report and attack paths (aurorlinux show %s)", "Recorre el reporte completo y las rutas de ataque (aurorlinux show %s)"},
	"ly_fu_ai":           {"Export the findings for an AI assistant to get the fix commands (aurorlinux show ai)", "Exporta los hallazgos para que una IA te entregue los comandos de corrección (aurorlinux show ai)"},
	"ly_fu_fix":          {"Generate a reviewed remediation script (aurorlinux audit system --fix-script fix.sh)", "Genera un script de remediación para revisar (aurorlinux audit system --fix-script remediar.sh)"},
	"ly_scan_details":    {"AurorLinux security scan details", "Detalles del escaneo de seguridad de AurorLinux"},
	"ly_scan_mode":       {"Scan mode", "Modo de escaneo"},
	"ly_mode_normal":     {"Normal", "Normal"},
	"ly_mode_pentest":    {"Pentest", "Pentest"},
	"ly_running_priv":    {"running privileged", "ejecutando con privilegios"},
	"ly_running_nonpriv": {"running non-privileged", "ejecutando sin privilegios"},
	"ly_modules":         {"AurorLinux modules", "Módulos de AurorLinux"},
	"ly_mod_compliance":  {"Compliance status", "Estado de cumplimiento"},
	"ly_mod_audit":       {"Security audit", "Auditoría de seguridad"},
	"ly_mod_privesc":     {"Privilege escalation", "Escalada de privilegios"},
	"ly_mod_vuln":        {"Vulnerability scan", "Escaneo de vulnerabilidades"},
	"ly_details_h":       {"Details", "Detalles"},
	"ly_hindex":          {"Hardening index", "Índice hardening"},
	"ly_tperf":           {"Tests performed", "Tests ejecutados"},
	"ly_apaths":          {"Attack paths", "Rutas de ataque"},
	"ly_tskip":           {"Tests skipped", "Tests omitidos"},
	"ly_components":      {"Software components", "Componentes de software"},
	"ly_c_fw":            {"Firewall", "Firewall"},
	"ly_c_ids":           {"Intrusion software", "Software de intrusión"},
	"ly_c_malware":       {"Malware scanner", "Antimalware"},
	"ly_files":           {"Files", "Archivos"},
	"ly_f_log":           {"Test and debug information", "Información de tests y depuración"},
	"ly_f_dat":           {"Report data", "Datos del reporte"},
	"ly_f_json":          {"Full report (JSON, for show)", "Reporte completo (JSON, para show)"},
	"ly_tag1":            {"Auditing, system hardening, privilege escalation and compliance", "Auditoría, hardening, escalada de privilegios y cumplimiento"},
	"ly_tag2":            {"for Linux and macOS", "para Linux y macOS"},
	"ly_no_report":       {"No saved report found (%s). Run: aurorlinux audit system", "No hay reporte guardado (%s). Ejecuta: aurorlinux audit system"},
	"ly_report_root":     {"The last audit ran as root: its report %s is readable by root only. Use: sudo aurorlinux show %s", "La última auditoría se ejecutó como root: su reporte %s solo lo puede leer root. Usa: sudo aurorlinux show %s"},
	"ly_no_test":         {"Test %s not found in %s", "El test %s no está en %s"},

	// Attack graph
	"sec_graph":     {"Attack graph (paths to root)", "Grafo de ataque (rutas a root)"},
	"ly_graph_none": {"No path to root found from the audited users", "No se encontró ruta a root desde los usuarios auditados"},
	"ly_graph_line": {"%s ⇒ %s (%s)", "%s ⇒ %s (%s)"},
	"step1":         {"1 step", "1 paso"},
	"stepN":         {"%d steps", "%d pasos"},
	"ly_paths":      {"Attack paths to root", "Rutas de ataque a root"},
	"ly_possible":   {"possible", "posible"},
	"ly_fu_graph":   {"Show the attack graph with evidence (aurorlinux show graph)", "Ver el grafo de ataque con evidencia (aurorlinux show graph)"},
	"st_exposed":    {"EXPOSED", "EXPUESTO"},
	"st_check":      {"CHECK NEEDED", "REVISAR"},
	"gn_group":      {"group %s", "grupo %s"},
	"gn_everyone":   {"any local user", "cualquier usuario local"},
	"gn_host":       {"host (outside the container)", "host (fuera del contenedor)"},
	"ge_member":     {"member of %s", "miembro de %s"},
	"ge_local":      {"is a local user", "es un usuario local"},
	"ge_sudo":       {"sudo %s", "sudo %s"},
	"ge_preload":    {"sudo with env_keep %s (attacker library)", "sudo con env_keep %s (librería del atacante)"},
	"ge_cap":        {"runs %s with %s", "ejecuta %s con %s"},
	"ge_suid":       {"runs SUID %s (GTFOBins)", "ejecuta %s SUID (GTFOBins)"},
	"ge_cve":        {"exploits %s %s", "explota %s %s"},
	"ge_escape":     {"escapes the container", "escapa del contenedor"},
	"ge_crontab":    {"adds a job to %s", "agrega una tarea a %s"},
	"ge_cron":       {"modifies %s (cron job of %s)", "modifica %s (tarea cron de %s)"},
	"ge_cronpath":   {"plants %q in %s (cron PATH)", "planta %q en %s (PATH de cron)"},
	"ge_crondir":    {"drops a script in %s (run as root)", "deja un script en %s (se ejecuta como root)"},
	"ge_sddir":      {"creates a root service in %s", "crea un servicio de root en %s"},
	"ge_unit":       {"modifies %s (runs as root)", "modifica %s (se ejecuta como root)"},
	"ge_svcfile":    {"redirects %s via symlink (service %s writes it as root)", "redirige %s con un symlink (el servicio %s lo escribe como root)"},
	"ge_service":    {"replaces %[2]s (service %[1]s, root)", "reemplaza %[2]s (servicio %[1]s, root)"},
	"ge_lddir":      {"installs a LaunchDaemon (root)", "instala un LaunchDaemon (root)"},
	"ge_path":       {"plants a binary in %s (root PATH)", "planta un binario en %s (PATH de root)"},
	"ge_critw":      {"writes %s", "escribe %s"},
	"ge_critr":      {"reads %s", "lee %s"},
	"ge_proc":       {"replaces %[2]s (running as root: %[1]s)", "reemplaza %[2]s (en ejecución como root: %[1]s)"},
	"ge_sock":       {"uses %s (privileged container)", "usa %s (contenedor privilegiado)"},
	"ge_shadow":     {"reads /etc/shadow and cracks the hashes", "lee /etc/shadow y crackea los hashes"},
	"ge_key":        {"uses the SSH private key of %s", "usa la llave SSH privada de %s"},
	"ge_shadowbak":  {"cracks hashes from %s", "crackea hashes de %s"},
	"ge_secret":     {"reuses a password found in files of %s", "reutiliza una contraseña hallada en archivos de %s"},
	"ge_ownpw":      {"reuses the password found in own history for sudo (member of %s)", "reutiliza para sudo la contraseña hallada en su propio historial (miembro de %s)"},
	"ge_ownpwf":     {"reuses a password found in own files for sudo (member of %s)", "reutiliza para sudo una contraseña hallada en sus propios archivos (miembro de %s)"},

	"demo_notice": {"[DEMO] Sample data from a fictitious server (web01): this machine is NOT being audited.", "[DEMO] Datos de ejemplo de un servidor ficticio (web01): este equipo NO se está auditando."},
	"PASS":        {"PASS", "OK"},
	"FAIL":        {"FAIL", "FALLA"},
	"SKIP":        {"SKIP", "OMITIDO"},
	"ERROR":       {"ERROR", "ERROR"},

	"critical": {"critical", "crítico"},
	"high":     {"high", "alto"},
	"medium":   {"medium", "medio"},
	"low":      {"low", "bajo"},
	"info":     {"info", "info"},

	"privesc":     {"PRIVESC", "ESCALADA"},
	"lateral":     {"LATERAL", "LATERAL"},
	"persistence": {"PERSISTENCE", "PERSISTENCIA"},

	// HTML
	"search":      {"Search…", "Buscar…"},
	"all":         {"All", "Todos"},
	"status":      {"Status", "Estado"},
	"severity":    {"Severity", "Severidad"},
	"generated":   {"Generated", "Generado"},
	"remediation": {"Remediation", "Remediación"},
	"references":  {"References", "Referencias"},
	"script":      {"Script", "Script"},
	"control":     {"Control", "Control"},
	"framework":   {"Framework", "Marco"},
	"checks":      {"Checks", "Controles"},

	// remediation script
	"fix_h1": {"AurorLinux remediation script", "Script de remediación de AurorLinux"},
	"fix_h2": {"REVIEW EVERY BLOCK BEFORE RUNNING. Run as root. Backups are saved as *.aurorlinux.bak", "REVISA CADA BLOQUE ANTES DE EJECUTARLO. Ejecutar como root. Los respaldos se guardan como *.aurorlinux.bak"},
	"fix_h3": {"Comment out any block you do not want to apply.", "Comenta cualquier bloque que no quieras aplicar."},

	"list_hdr": {"ID          SEV       CATEGORY    PLATFORMS      TITLE", "ID          SEV       CATEGORÍA   PLATAFORMAS    TÍTULO"},

	"usage": {`AurorLinux — Linux & macOS security audit

Usage:
  aurorlinux [audit] [flags]     run the audit (default)
  aurorlinux show FILE.json      view a saved report in the terminal (no browser needed)
  aurorlinux show graph          attack graph of the last audit (paths to root)
  aurorlinux show ai [-anon]     write aurorlinux-ai.md: findings + prompt to get fixes from an AI
  aurorlinux list [--all]        list available checks
  aurorlinux demo                sample run on a fictitious server (no audit)
  aurorlinux version

Global flags:
  --esp                 run and report everything in Spanish

Audit flags:
  -report FILE          full plain-text report (read with less, send by mail)
  -json FILE            write JSON report ("-" = stdout); reopen with "show"
  -html FILE            write interactive HTML report (desktop)
  -fix-script FILE      generate a remediation bash script (never executed)
  -ai FILE              write a Markdown prompt for an AI assistant (fix commands)
  -anon                 with -ai: replace hostname and user name with placeholders
  -baseline FILE        previous JSON report to compute drift
  -checks DIR           extra/override YAML checks directory
  -category LIST        only these categories (comma-separated)
  -only LIST            only these check IDs (comma-separated)
  -min-severity SEV     low|medium|high|critical
  -ignore-when          evaluate checks even if their precondition is not met
  -workers N            parallel workers
  -delay MS             pause between streamed lines (default 180 on a terminal)
  -quick, -Q            no visual pacing (fast run)
  -d                    detailed console output (description, MITRE, compliance, script)
  -v                    show passed checks too
  -q                    no console output
  -no-color             disable colors

Show flags:
  -id LIST  -status LIST (FAIL,PASS,SKIP,ERROR)  -category LIST  -min-severity SEV
  -v (include passed)  -no-pager  -no-color

Exit codes: 0 no failures · 1 low/medium failures · 2 high/critical failures · 3 usage error
`, `AurorLinux — auditoría de seguridad para Linux y macOS

Uso:
  aurorlinux [audit] [flags]     ejecuta la auditoría (por defecto)
  aurorlinux show ARCHIVO.json   ve un reporte guardado en la terminal (sin navegador)
  aurorlinux show graph          grafo de ataque de la última auditoría (rutas a root)
  aurorlinux show ai [-anon]     genera aurorlinux-ai.md: hallazgos + prompt para que una IA entregue la solución
  aurorlinux list [--all]        lista los controles disponibles
  aurorlinux demo                ejecución de ejemplo con un servidor ficticio (no audita)
  aurorlinux version

Flags globales:
  --esp                 ejecuta y reporta todo en español

Flags de auditoría:
  -report ARCHIVO       informe completo en texto plano (léelo con less, envíalo por correo)
  -json ARCHIVO         reporte JSON ("-" = salida estándar); se reabre con "show"
  -html ARCHIVO         reporte HTML interactivo (escritorio)
  -fix-script ARCHIVO   genera un script bash de remediación (nunca se ejecuta)
  -ai ARCHIVO           genera un prompt Markdown para un asistente de IA (comandos de corrección)
  -anon                 con -ai: reemplaza hostname y usuario por marcadores
  -baseline ARCHIVO     reporte JSON anterior para calcular cambios (drift)
  -checks DIR           directorio con controles YAML extra o que reemplazan
  -category LISTA       solo estas categorías (separadas por coma)
  -only LISTA           solo estos IDs (separados por coma)
  -min-severity SEV     low|medium|high|critical
  -ignore-when          evalúa los controles aunque no se cumpla su precondición
  -workers N            workers en paralelo
  -delay MS             pausa entre líneas (por defecto 180 en terminal)
  -quick, -Q            sin pausas visuales (ejecución rápida)
  -d                    salida detallada (descripción, MITRE, cumplimiento, script)
  -v                    muestra también los controles aprobados
  -q                    sin salida en consola
  -no-color             sin colores

Flags de show:
  -id LISTA  -status LISTA (FAIL,PASS,SKIP,ERROR)  -category LISTA  -min-severity SEV
  -v (incluye aprobados)  -no-pager  -no-color

Códigos de salida: 0 sin fallas · 1 fallas bajas/medias · 2 fallas altas/críticas · 3 error de uso
`},
}
