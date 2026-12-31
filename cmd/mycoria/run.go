package main

import (
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"runtime"
	"runtime/pprof"
	"syscall"
	"time"

	"github.com/lmittmann/tint"
	"github.com/mattn/go-colorable"
	"github.com/mattn/go-isatty"
	"github.com/spf13/cobra"

	"github.com/mycoria/mycoria"
	"github.com/mycoria/mycoria/config"
	"github.com/mycoria/mycoria/config/storage"
	"github.com/mycoria/mycoria/m"
)

func init() {
	rootCmd.AddCommand(runCmd)
}

var runCmd = &cobra.Command{
	Use:  "run",
	RunE: run,
}

func run(cmd *cobra.Command, args []string) error {
	// Every error from here on carries its own hint, which the usage would
	// hide.
	cmd.SilenceUsage = true

	p, err := resolvePaths(*dirFlag, *configDirFlag, *stateDirFlag, *configFile)
	if err != nil {
		return err
	}
	p, err = p.withConfigDefaults()
	if err != nil {
		return err
	}
	c, err := loadConfig(p)
	if err != nil {
		return err
	}

	// Modify config.
	c.SetDevMode(*devMode)

	// Get log level.
	level, err := logLevelOf(*logLevel)
	if err != nil {
		return err
	}

	// Setup logging.
	// Define output.
	logOutput := os.Stdout
	// Create handler depending on OS.
	var logHandler slog.Handler
	switch runtime.GOOS {
	case "windows":
		logHandler = tint.NewTextHandler(
			colorable.NewColorable(logOutput),
			&tint.Options{
				AddSource:   true,
				Level:       level,
				TimeFormat:  time.DateTime,
				ReplaceAttr: cleanLogAttr,
			},
		)
	case "linux", "darwin":
		logHandler = tint.NewTextHandler(logOutput, &tint.Options{
			AddSource:   true,
			Level:       level,
			TimeFormat:  time.DateTime,
			ReplaceAttr: cleanLogAttr,
			NoColor:     !isatty.IsTerminal(logOutput.Fd()),
		})
	default:
		logHandler = tint.NewTextHandler(os.Stdout, &tint.Options{
			AddSource:   true,
			Level:       level,
			TimeFormat:  time.DateTime,
			ReplaceAttr: cleanLogAttr,
			NoColor:     true,
		})
	}
	// Set as default logger.
	slog.SetDefault(slog.New(logHandler))
	slog.SetLogLoggerLevel(level)

	identity, lock, err := lockStateAndLoadIdentity(c, p, *identityFlag)
	if err != nil {
		return err
	}
	// Keeps the lock referenced, and so held, until the router stopped: an
	// unreferenced os.File is closed when it is garbage collected.
	defer lock.Close() //nolint:errcheck // Closing only releases the lock.

	// Setup up everything.
	myco, err := mycoria.New(Version, c, identity)
	if err != nil {
		return fmt.Errorf("failed to initialize mycoria: %w", err)
	}

	// Log own Router ID on start.
	slog.Info(
		"starting mycoria",
		"version", Version,
		"id", identity.IP,
	)

	// Finalize and start all workers.
	err = myco.Start()
	if err != nil {
		return fmt.Errorf("failed to start mycoria: %w", err)
	}
	announceDashboard(os.Stdout, slog.Default(), c, identity.IP, myco.API(), isatty.IsTerminal(logOutput.Fd()))

	// Wait for signal.
	signalCh := make(chan os.Signal, 1)
	signal.Notify(
		signalCh,
		os.Interrupt,
		syscall.SIGHUP,
		syscall.SIGINT,
		syscall.SIGTERM,
		syscall.SIGQUIT,
		sigUSR1,
	)

signalLoop:
	for {
		select {
		case sig := <-signalCh:
			// Only print and continue to wait if SIGUSR1
			if sig == sigUSR1 {
				printStackTo(os.Stderr, "PRINTING STACK ON REQUEST")
				continue signalLoop
			}

			fmt.Println(" <INTERRUPT>") // CLI output.
			slog.Warn("program was interrupted, stopping")

			// catch signals during shutdown
			go func() {
				forceCnt := 5
				for {
					<-signalCh
					forceCnt--
					if forceCnt > 0 {
						fmt.Printf(" <INTERRUPT> again, but already shutting down - %d more to force\n", forceCnt)
					} else {
						printStackTo(os.Stderr, "PRINTING STACK ON FORCED EXIT")
						os.Exit(1)
					}
				}
			}()

			go func() {
				time.Sleep(3 * time.Minute)
				printStackTo(os.Stderr, "PRINTING STACK - TAKING TOO LONG FOR SHUTDOWN")
				os.Exit(1)
			}()

			if !myco.Stop() {
				slog.Error("failed to stop mycoria")
				os.Exit(1)
			}
			break signalLoop

		case <-myco.Done():
			break signalLoop
		}
	}

	return nil
}

func printStackTo(writer io.Writer, msg string) {
	_, err := fmt.Fprintf(writer, "===== %s =====\n", msg)
	if err == nil {
		err = pprof.Lookup("goroutine").WriteTo(writer, 1)
	}
	if err != nil {
		slog.Error("failed to write stack trace", "err", err)
	}
}

// logLevelOf returns the log level that --log names: info if it is empty.
func logLevelOf(name string) (slog.Level, error) {
	level := slog.LevelInfo
	if name == "" {
		return level, nil
	}
	err := level.UnmarshalText([]byte(name))
	if err != nil {
		return 0, fmt.Errorf("invalid log level: %w: use debug, info, warn or error", err)
	}
	return level, nil
}

// lockStateAndLoadIdentity finds the router's state directory, which the
// config's deprecated system.state_path may set, locks it against a second
// router, and then loads the router's identity. The caller closes the lock
// when the router stopped.
func lockStateAndLoadIdentity(c *config.Config, p paths, identityPath string) (*m.Address, io.Closer, error) {
	stateDir, err := p.stateDirOf(c.System.StatePath)
	if err != nil {
		return nil, nil, err
	}
	stateDir, err = storage.UseStateDir(c, stateDir)
	if err != nil {
		return nil, nil, err
	}
	lock, err := lockState(stateDir)
	if err != nil {
		return nil, nil, err
	}
	identity, err := storage.LoadIdentity(c, p.configDir, identityPath)
	if err != nil {
		_ = lock.Close() // The router does not start.
		return nil, nil, fmt.Errorf("failed to load identity: %w", err)
	}
	return identity, lock, nil
}
