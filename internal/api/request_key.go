package api

func ValidUUIDKey(value string) bool {
	if len(value) != 32 && len(value) != 36 {
		return false
	}
	for i, c := range value {
		if len(value) == 36 && (i == 8 || i == 13 || i == 18 || i == 23) {
			if c != '-' {
				return false
			}
			continue
		}
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			return false
		}
	}
	return true
}
