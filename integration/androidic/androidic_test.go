package androidic

import (
	"encoding/xml"
	"testing"

	"github.com/stretchr/testify/require"
)

// anrDump is a uiautomator dump taken in CI while a fresh emulator showed
// the launcher's "isn't responding" dialog over the app under test.
const anrDump = `<hierarchy rotation="0"><node index="0" text="" resource-id="" class="android.widget.FrameLayout" package="android" content-desc="" bounds="[70,733][1010,1187]"><node index="0" text="Pixel Launcher isn't responding" resource-id="android:id/alertTitle" class="android.widget.TextView" package="android" content-desc="" bounds="[133,796][947,859]" /><node index="1" text="Close app" resource-id="android:id/aerr_close" class="android.widget.Button" package="android" content-desc="" bounds="[70,898][1010,1024]" /><node index="2" text="Wait" resource-id="android:id/aerr_wait" class="android.widget.Button" package="android" content-desc="" bounds="[70,1024][1010,1150]" /></node></hierarchy>`

func TestANRWait(t *testing.T) {
	var root uiNode
	require.NoError(t, xml.Unmarshal([]byte(anrDump), &root))

	wait, ok := anrWait(root)
	require.True(t, ok, "the dialog's Wait button must be found")

	x, y, err := wait.center()
	require.NoError(t, err)
	require.Equal(t, [2]int{540, 1087}, [2]int{x, y})

	var app uiNode
	require.NoError(
		t,
		xml.Unmarshal(
			[]byte(
				`<hierarchy><node text="Wait" resource-id="com.tailscale.ipn:id/wait" package="com.tailscale.ipn" bounds="[0,0][10,10]" /></hierarchy>`,
			),
			&app,
		),
	)

	_, ok = anrWait(app)
	require.False(t, ok, "an app's own Wait button is not a system dialog")
}
