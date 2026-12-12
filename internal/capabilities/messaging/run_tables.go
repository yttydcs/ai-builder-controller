package messaging

import (
	"slices"
)

func ValidateMessageWriteback(columns []WritebackColumn, config MessageWritebackConfig) error {
	if !config.Enabled {
		return nil
	}
	seen := map[string]bool{}
	for _, id := range []string{config.StatusColumnID, config.OutputColumnID, config.ErrorColumnID} {
		if id == "" {
			continue
		}
		i := slices.IndexFunc(columns, func(c WritebackColumn) bool { return c.ID == id })
		if i < 0 || seen[id] {
			return invalid("Writeback requires distinct column IDs from the source table.")
		}
		col := columns[i]
		switch col.Type {
		case "primary_text", "text", "long_text", "single_select", "json":
		default:
			return invalid("Writeback columns must accept text, JSON or a single select value.")
		}
		seen[id] = true
	}
	if len(seen) == 0 {
		return invalid("Specify at least one writeback column.")
	}
	return nil
}

type WritebackColumn struct{ ID, Type string }
