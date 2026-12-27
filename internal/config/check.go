package config

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/pelletier/go-toml/v2"
)

// Check validates the file locally for doctor --config-only.
// Decoder errors can quote entire lines, including credentials.
func Check(data []byte) error {
	var raw tomlConfig
	err := toml.NewDecoder(bytes.NewReader(data)).DisallowUnknownFields().Decode(&raw)
	if err != nil {
		var unknown *toml.StrictMissingError
		var invalid *toml.DecodeError
		switch {
		case errors.As(err, &unknown) && len(unknown.Errors) > 0:
			first := unknown.Errors[0]
			line, col := first.Position()
			if key := first.Key(); len(key) == 1 && key[0] == "proxies" {
				return fmt.Errorf("unknown option at line %d, column %d: put proxies under [network]", line, col)
			}
			return fmt.Errorf("unknown option at line %d, column %d", line, col)
		case errors.As(err, &invalid):
			line, col := invalid.Position()
			return fmt.Errorf("invalid TOML or option type at line %d, column %d", line, col)
		default:
			return errors.New("invalid TOML configuration")
		}
	}

	conf, err := raw.config()
	if err != nil || conf.Validate() != nil {
		return errors.New("invalid configuration: check required fields and option values")
	}
	return nil
}
