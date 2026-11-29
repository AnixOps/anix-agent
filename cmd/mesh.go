package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/spf13/cobra"

	"github.com/AnixOps/anix-agent/v5/api/panel"
	"github.com/AnixOps/anix-agent/v5/common/layout"
	"github.com/AnixOps/anix-agent/v5/mesh"
)

// `anix-agent mesh takeover` and `anix-agent mesh restore` (docs/mesh.md):
// as root, stop the node's existing mesh program so the Agent's networks
// can start, and bring it back. The takeover first keeps the node's local
// legacy network for the Agent. The names come from the deployment, on the
// command line.

func init() {
	var spec panel.MeshTakeover
	meshCommand := &cobra.Command{Use: "mesh", Short: "Take the node's existing mesh program over, or give it back"}
	takeover := &cobra.Command{
		Use:   "takeover",
		Short: "Stop the existing mesh program (start at boot first, then the services and processes); its files stay",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Geteuid() != 0 {
				return errors.New("mesh takeover needs root")
			}
			if err := (&panel.Mesh{Takeover: &spec}).Validate(); err != nil {
				return err
			}
			// The standalone installer, when installed, is taken over too.
			if mesh.InstallerInstalled(nil) {
				if added, changed := mesh.WithInstaller(&spec); changed {
					spec = *added
					fmt.Fprintf(cmd.OutOrStdout(), "The standalone installer is installed: also taking over %s and process %s.\n",
						mesh.InstallerService, mesh.InstallerProcess)
				}
			}
			if spec.Empty() {
				return errors.New("name the program with --service or --process")
			}
			// Keep the local legacy network for the Agent before anything
			// is stopped: it cannot be read once the program is gone, and
			// the Agent does not run as root. A file that cannot be used
			// stops the takeover; fix it first.
			record := filepath.Join(layout.StateDir, "mesh", "legacy-kept.json")
			if err := mesh.KeepLegacy(mesh.LegacySource, record, nil); err != nil {
				return fmt.Errorf("keep the local legacy network (nothing was stopped): %w", err)
			}
			kept, err := mesh.LoadLegacyRecord(record)
			if err != nil && !errors.Is(err, fs.ErrNotExist) {
				return fmt.Errorf("the record of kept legacy networks (nothing was stopped): %w", err)
			}
			for _, item := range kept {
				fmt.Fprintf(cmd.OutOrStdout(), "Kept the local legacy network %s for the Agent.\n", item.Name)
			}
			result := (&mesh.Takeover{}).Stop(&spec)
			if !result.Found {
				fmt.Fprintln(cmd.OutOrStdout(), "No existing mesh program runs.")
			} else {
				fmt.Fprintf(cmd.OutOrStdout(), "Stopped: %s\nRestore with: anix-agent mesh restore\n", strings.Join(result.Stopped, ", "))
			}
			if result.Error != "" {
				return errors.New(result.Error)
			}
			return nil
		},
	}
	takeover.Flags().StringSliceVar(&spec.ServiceNames, "service", nil, "a systemd service of the program (repeatable)")
	takeover.Flags().StringSliceVar(&spec.ProcessNames, "process", nil, "a process name of the program (repeatable)")
	restore := &cobra.Command{
		Use:   "restore",
		Short: "Start the services the takeover stopped again; stop the node's mesh networks in the panel first",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if os.Geteuid() != 0 {
				return errors.New("mesh restore needs root")
			}
			restored, err := (&mesh.Takeover{}).Restore()
			if len(restored) > 0 {
				fmt.Fprintf(cmd.OutOrStdout(), "Started: %s\n", strings.Join(restored, ", "))
			}
			return err
		},
	}
	meshCommand.AddCommand(takeover, restore)
	command.AddCommand(meshCommand)
}
