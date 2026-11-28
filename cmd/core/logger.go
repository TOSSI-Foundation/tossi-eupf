package core

import (
	"fmt"

	"github.com/TOSSI-Foundation/tossi-eupf/cmd/config"
	"github.com/rs/zerolog"
)

// InitLogger: package logline sets up the eUPF's logging while the program starts (its init, before the config
// package logs), so every line is a TossiCore line from the first one; nothing is left to do here.
func InitLogger() {}

func SetLoggerLevel(loggingLevel string) error {
	if loggingLevel == "" {
		return fmt.Errorf("Logging level can't be empty")
	}
	if loglvl, err := zerolog.ParseLevel(loggingLevel); err == nil {
		zerolog.SetGlobalLevel(loglvl)
		config.Conf.LoggingLevel = zerolog.GlobalLevel().String()
	} else {
		return fmt.Errorf("Can't parse logging level: '%s'", loggingLevel)
	}
	return nil
}
