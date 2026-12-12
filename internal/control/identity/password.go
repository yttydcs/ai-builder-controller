package identity

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
)

const passwordIterations = 600000

func passwordValid(password string) bool {
	size := utf8.RuneCountInString(password)
	return utf8.ValidString(password) && size >= 15 && size <= 128 && len(password) <= 1024
}

func hashPassword(password string) (string, error) {
	var salt [16]byte
	rand.Read(salt[:])
	key, err := pbkdf2.Key(sha256.New, password, salt[:], passwordIterations, 32)
	if err != nil {
		return "", err
	}
	return "pbkdf2-sha256$v1$" + strconv.Itoa(passwordIterations) + "$" + base64.RawStdEncoding.EncodeToString(salt[:]) + "$" + base64.RawStdEncoding.EncodeToString(key), nil
}

func verifyPassword(value, password string) bool {
	parts := strings.Split(value, "$")
	if len(parts) != 5 || parts[0] != "pbkdf2-sha256" || parts[1] != "v1" {
		return false
	}
	iterations, err := strconv.Atoi(parts[2])
	if err != nil || iterations < passwordIterations || iterations > 1200000 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || len(salt) != 16 {
		return false
	}
	expected, err := base64.RawStdEncoding.DecodeString(parts[4])
	if err != nil || len(expected) != 32 {
		return false
	}
	key, err := pbkdf2.Key(sha256.New, password, salt, iterations, 32)
	return err == nil && subtle.ConstantTimeCompare(key, expected) == 1
}
