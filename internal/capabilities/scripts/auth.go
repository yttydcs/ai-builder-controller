package scripts

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"strings"
)

const TokenPrefix = "asrun_"

func (s *Store) ScriptToken(run ScriptRun) string {
	mac := hmac.New(sha256.New, []byte(s.control.SigningKey))
	fmt.Fprintf(mac, "script-runtime-v1\x00%s\x00%s\x00%s\x00%d\x00%s", run.ID, run.ProjectID, run.TriggeredByUser, run.HopCount, run.Instance)
	if run.AllowedScopes != nil {
		mac.Write([]byte("\x00" + strings.Join(run.AllowedScopes, ",")))
	}
	return TokenPrefix + run.ID + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func scriptForbidden() error {
	return problem(403, "SCRIPT_FORBIDDEN", "Your current script access does not permit this action.")
}
