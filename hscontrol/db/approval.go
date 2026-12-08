package db

import (
	"github.com/glebarez/sqlite"
	"github.com/juanfont/headscale/hscontrol/types"
	"gorm.io/gorm"
	"tailscale.com/types/key"
)

func addDeviceApproval(tx *gorm.DB) error {
	return tx.Transaction(func(tx *gorm.DB) error {
		boolean := "boolean"
		if tx.Name() == sqlite.DriverName {
			boolean = "numeric"
		}

		if !tx.Migrator().HasColumn(&types.Node{}, "approved") {
			err := tx.Exec(
				"ALTER TABLE nodes ADD COLUMN approved " + boolean + " NOT NULL DEFAULT false",
			).Error
			if err != nil {
				return err
			}

			// Devices admitted before the upgrade stay admitted.
			err = tx.Exec("UPDATE nodes SET approved = true").Error
			if err != nil {
				return err
			}
		}

		if !tx.Migrator().HasColumn(&types.Credential{}, "preapproved") {
			err := tx.Exec(
				"ALTER TABLE credentials ADD COLUMN preapproved " + boolean + " NOT NULL DEFAULT false",
			).Error
			if err != nil {
				return err
			}
		}

		return tx.Exec(
			"CREATE INDEX IF NOT EXISTS idx_nodes_machine_key ON nodes(machine_key)",
		).Error
	})
}

// DeviceApproved reports the decision the profiles of machine share, and
// whether any profile exists to hold one. The caller holds the registration
// lock of machine, which keeps its profiles equal.
func DeviceApproved(tx *gorm.DB, machine key.MachinePublic) (bool, bool, error) {
	// An empty legacy key identifies no device.
	if machine.IsZero() {
		return false, false, nil
	}

	var approved []bool

	err := tx.Model(&types.Node{}).
		Where("machine_key = ?", machine.String()).
		Limit(1).
		Pluck("approved", &approved).Error
	if err != nil || len(approved) == 0 {
		return false, false, err
	}

	return approved[0], true, nil
}

// SetDeviceApproved writes the decision to every profile of the device
// node id runs on, and returns the profiles it changed. The nodes of one
// machine key are one device, whoever owns them.
func SetDeviceApproved(
	tx *gorm.DB,
	machine key.MachinePublic,
	id types.NodeID,
	approved bool,
) ([]types.NodeID, error) {
	q := tx.Model(&types.Node{}).Where("approved <> ?", approved)

	// An empty legacy key identifies no device.
	if machine.IsZero() {
		q = q.Where("id = ?", id)
	} else {
		q = q.Where("machine_key = ?", machine.String())
	}

	var changed []types.NodeID

	err := q.Session(&gorm.Session{}).Pluck("id", &changed).Error
	if err != nil || len(changed) == 0 {
		return nil, err
	}

	return changed, tx.Model(&types.Node{}).
		Where("id IN ?", changed).
		Update("approved", approved).Error
}
