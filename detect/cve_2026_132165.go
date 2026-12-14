package detect

import (
	"path"
	"strings"
)

// MatchDrupalInstaller detects unauthenticated access to the Drupal core
// installer (CVE-2026-132165 / CVE-2026-136716) in every form Apache/PHP
// still executes as install.php.
func MatchDrupalInstaller(paths []string) (string, bool) {
	for _, p := range paths {
		decoded := strings.ReplaceAll(FoldForMatch(DecodeRounds(p)), `\`, "/")
		// Per-segment normalization for forms Apache/PHP still executes as
		// install.php:
		//   PATH_INFO        /core/install.php/x        (prefix match below)
		//   path parameter   /core/install.php;.css     (;... stripped)
		//   trailing dot     /core/install.php.         (. / space stripped)
		//   ADS suffix       /core/install.php::$DATA   (:... stripped)
		//   NUL suffix       /core/install.php%00.txt   (cut at NUL)
		segs := strings.Split(decoded, "/")
		for i, seg := range segs {
			if j := strings.IndexAny(seg, ";:\x00"); j >= 0 {
				seg = seg[:j]
			}
			segs[i] = strings.TrimRight(seg, ". ")
		}
		cleaned := path.Clean("/" + strings.Join(segs, "/"))
		switch {
		case strings.HasSuffix(cleaned, "/core/install.php") || strings.Contains(cleaned, "/core/install.php/"):
			return "drupal-installer", true
		case cleaned == "/install.php" || strings.HasPrefix(cleaned, "/install.php/"):
			return "drupal-installer-root", true
		}
	}
	return "", false
}
