package contract

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

func ValidFilename(name string) bool {
	if !utf8.ValidString(name) || strings.TrimSpace(name) != name || len(name) == 0 || len(name) > 180 || name == "." || name == ".." || strings.HasSuffix(name, ".") || strings.ContainsAny(name, `/\<>:"|?*`) {
		return false
	}
	for _, character := range name {
		if unicode.IsControl(character) {
			return false
		}
	}
	base := strings.ToUpper(strings.SplitN(name, ".", 2)[0])
	if base == "CON" || base == "PRN" || base == "AUX" || base == "NUL" {
		return false
	}
	return !(len(base) == 4 && (strings.HasPrefix(base, "COM") || strings.HasPrefix(base, "LPT")) && base[3] >= '1' && base[3] <= '9')
}
