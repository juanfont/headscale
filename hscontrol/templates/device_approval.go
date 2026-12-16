package templates

import (
	"github.com/chasefleming/elem-go"
)

// DeviceApproval tells an administrator how to approve a waiting device.
func DeviceApproval() *elem.Element {
	return page(
		"headscale - Device approval",
		H1(elem.Text("Device approval")),
		P(elem.Text(
			"A device that waits for approval is registered, but it cannot reach other devices yet. "+
				"A Headscale administrator approves it on the Headscale server.",
		)),
		P(elem.Text("List the devices that wait:")),
		codeBlockText("headscale nodes list --filter approved=false"),
		P(elem.Text("Approve a device:")),
		codeBlockText("headscale nodes approve <NODE>"),
		P(
			elem.Text(
				"The device starts to work as soon as it is approved, without a new login.",
			),
		),
	)
}
