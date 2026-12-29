package grafana

import (
	"strings"

	"github.com/grafana/grafana-foundation-sdk/go/common"
	"github.com/grafana/grafana-foundation-sdk/go/dashboard"
	"github.com/grafana/grafana-foundation-sdk/go/units"
)

// perInstance is a gauge kept apart by server.
func perInstance(name string, matchers ...string) string {
	return "max by (instance) (" + metric(name, matchers...) + ")"
}

func process(b *dashboard.DashboardBuilder) {
	b.WithRow(dashboard.NewRowBuilder("Process: does Headscale have headroom?")).
		WithPanel(limited(
			graph(
				"CPU",
				"CPU used over GOMAXPROCS: the share of the CPU Go "+
					"may use. Sustained near the top, map generation queues and "+
					"every other panel gets slower.",
				units.PercentUnit,
				query(
					rate("instance", "process_cpu_seconds_total")+
						" / on (instance) "+perInstance("go_sched_gomaxprocs_threads"),
					"{{instance}}",
				),
			).Min(0),
			worseAbove(cpuLimit*3/4, cpuLimit),
		)).
		WithPanel(graph("Memory",
			"Resident memory, the Go heap in use, and GOMEMLIMIT "+
				"when one is set. Memory grows with nodes and peers; a climb "+
				"without more nodes is a leak. Resident far above the heap is "+
				"memory Go has not yet returned to the OS.",
			units.BytesIEC,
			query(perInstance("process_resident_memory_bytes"), "{{instance}} resident"),
			query(
				perInstance("go_memstats_heap_inuse_bytes"),
				"{{instance}} heap in use",
			),
			// Unset, GOMEMLIMIT is math.MaxInt64 and would flatten the axis.
			query(
				perInstance("go_gc_gomemlimit_bytes")+" < 1e18",
				"{{instance}} GOMEMLIMIT",
			),
		)).
		WithPanel(limited(
			graph(
				"File descriptors",
				"Open file descriptors over the limit. Every connected "+
					"node holds a connection, so this tracks the tailnet's size; "+
					"at the limit new nodes cannot connect. Raise LimitNOFILE "+
					"well before that.",
				units.PercentUnit,
				query(
					"max by (instance) ("+metric("process_open_fds")+" / "+
						metric("process_max_fds")+")",
					"{{instance}}",
				),
			).Max(1).Min(0),
			worseAbove(fdLimit*7/8, fdLimit),
		)).
		WithPanel(graph(
			"Network",
			"Bytes per second received and sent in Headscale's network "+
				"namespace: Headscale alone in a container, the whole host "+
				"without one. Sending tracks map updates to nodes, so a full "+
				"update to a large tailnet shows as a spike.",
			units.BytesPerSecondIEC,
			query(
				rate("instance", "process_network_receive_bytes_total"),
				"{{instance}} received",
			),
			query(
				rate("instance", "process_network_transmit_bytes_total"),
				"{{instance}} sent",
			),
		))
}

// goRuntime is for finding why memory or CPU grow. Collapsed: the
// overview and the Process row say whether to look.
func goRuntime(b *dashboard.DashboardBuilder) {
	b.WithRow(dashboard.NewRowBuilder("Go runtime: is the garbage collector coping?").
		Collapsed(true).
		WithPanel(tile(
			"Go version",
			"The Go release the running binary was built with. Servers on "+
				"different versions mean a rollout is half done.",
			"",
			"max by (version) ("+metric("go_info")+")",
		).
			TextMode(common.BigValueTextModeName).
			GraphMode(common.BigValueGraphModeNone).
			ColorMode(common.BigValueColorModeNone).
			DisplayName("${__field.labels.version}").
			Span(4)).
		WithPanel(tile(
			"GOGC",
			"The GC target: the heap may grow by this percentage of the live "+
				"heap before the next collection. 100 is the default; higher "+
				"trades memory for less GC CPU.",
			units.Percent,
			"max("+metric("go_gc_gogc_percent")+")",
		).
			GraphMode(common.BigValueGraphModeNone).
			Span(4)).
		WithPanel(tile(
			"GOMEMLIMIT",
			"The soft memory limit the GC works to stay under. Unset, the "+
				"heap grows to twice the live heap; set, the GC runs harder "+
				"near the limit. Set it a little under the container's limit "+
				"so Go collects before the OOM killer acts.",
			units.BytesIEC,
			"max("+metric("go_gc_gomemlimit_bytes")+")",
		).
			GraphMode(common.BigValueGraphModeNone).
			Mappings([]dashboard.ValueMapping{{RangeMap: &dashboard.RangeMap{
				Type: dashboard.MappingTypeRangeToText,
				// Unset is math.MaxInt64.
				Options: dashboard.DashboardRangeMapOptions{
					From:   new(1e18),
					Result: dashboard.ValueMappingResult{Text: new("Unset")},
				},
			}}}).
			Span(4)).
		WithPanel(tile(
			"GOMAXPROCS",
			"OS threads that may run Go code at once: the CPU Headscale can "+
				"use. Go 1.25 and later follow the container's CPU limit.",
			units.Short,
			"max("+metric("go_sched_gomaxprocs_threads")+")",
		).
			GraphMode(common.BigValueGraphModeNone).
			Span(4)).
		WithPanel(tile(
			"Since last GC",
			"Time since the last collection finished. Under steady load it "+
				"stays at seconds; minutes on an idle server are normal.",
			units.Seconds,
			"time() - max("+metric("go_memstats_last_gc_time_seconds")+")",
		).
			GraphMode(common.BigValueGraphModeNone).
			Span(4)).
		WithPanel(tile(
			"Heap objects",
			"Objects live on the heap right now. GC work scales with it more "+
				"than with bytes: many small objects cost more than a few "+
				"large ones.",
			units.Short,
			"sum("+metric("go_memstats_heap_objects")+")",
		).
			Span(4)).
		WithPanel(graph(
			"Heap",
			"Heap allocated (live and not yet collected), the target the next "+
				"GC fires at, and memory kept from the OS but unused. Allocated "+
				"touching the target over and over is the GC running at its "+
				"pace; retained memory is returned to the OS over minutes.",
			units.BytesIEC,
			query(perInstance("go_memstats_heap_alloc_bytes"), "{{instance}} allocated"),
			query(
				perInstance("go_memstats_next_gc_bytes"),
				"{{instance}} next GC target",
			),
			query(
				"max by (instance) ("+metric("go_memstats_heap_idle_bytes")+
					" - "+metric("go_memstats_heap_released_bytes")+")",
				"{{instance}} retained, unused",
			),
		)).
		WithPanel(graph(
			"Allocation rate",
			"Bytes allocated per second. Each byte is later GC work, so this "+
				"is the load the collector has to keep up with. Map "+
				"generation for large tailnets is the usual source.",
			units.BytesPerSecondIEC,
			query(rate("instance", "go_memstats_alloc_bytes_total"), "{{instance}}"),
		)).
		WithPanel(graph("GC pauses",
			"Mean stop-the-world GC pause in the window, and the longest "+
				"of the recent cycles Go keeps. Every stream stops for a pause, "+
				"so pauses over a few milliseconds are felt by every node at "+
				"once.",
			units.Seconds,
			query(mean("instance", "go_gc_duration_seconds"), "{{instance}} mean"),
			// Prometheus 3 writes the label as "1.0", earlier ones as "1".
			query(
				perInstance("go_gc_duration_seconds", `quantile=~"1|1.0"`),
				"{{instance}} recent max",
			),
		)).
		WithPanel(graph(
			"GC cycles",
			"Collections per second. Climbing with the allocation rate is "+
				"the GC doing its job; climbing alone, with the heap near "+
				"GOMEMLIMIT, is the GC thrashing to stay under the limit.",
			units.OpsPerSecond,
			query(rate("instance", "go_gc_duration_seconds_count"), "{{instance}}"),
		)).
		WithPanel(graph(
			"Goroutines and threads",
			"Goroutines and OS threads. A few goroutines per "+
				"connected node is normal; a count that keeps climbing while "+
				"nodes stay level is a leak. Threads climbing means "+
				"goroutines block in system calls, often slow disk I/O.",
			units.Short,
			query(perInstance("go_goroutines"), "{{instance}} goroutines"),
			query(perInstance("go_threads"), "{{instance}} threads"),
		)).
		WithPanel(stacked(
			"Runtime memory besides the heap",
			"Memory the Go runtime holds for itself. Stacks grow with "+
				"goroutines, so with connected nodes; the rest is bookkeeping "+
				"that should stay small next to the heap.",
			units.BytesIEC,
			query(sumBy("", metric("go_memstats_stack_sys_bytes")), "stacks"),
			query(sumBy("", metric("go_memstats_mspan_sys_bytes")), "spans"),
			query(sumBy("", metric("go_memstats_mcache_sys_bytes")), "mcache"),
			query(sumBy("", metric("go_memstats_gc_sys_bytes")), "GC metadata"),
			query(sumBy("", metric("go_memstats_buck_hash_sys_bytes")), "profiling"),
			query(sumBy("", metric("go_memstats_other_sys_bytes")), "other"),
		)))
}

// hostMetric is a node_exporter metric of the selected hosts.
func hostMetric(name string, matchers ...string) string {
	return name + "{" + strings.Join(
		append([]string{`instance="$` + nodeVar + `"`}, matchers...),
		", ",
	) + "}"
}

// Filesystems that hold no data of Headscale's.
const realFS = `fstype!~"tmpfs|ramfs|overlay|squashfs|nsfs|autofs|fuse.*"`

// host charts the machine under Headscale. Collapsed: it needs
// node_exporter, which not every deployment scrapes.
func host(b *dashboard.DashboardBuilder) {
	b.WithRow(dashboard.NewRowBuilder("Host: is the machine under it healthy?").
		Collapsed(true).
		WithPanel(graph(
			"CPU",
			"Share of the host's CPU busy, and the part spent waiting for "+
				"disk. Headscale near its own limit on a busy host competes "+
				"for CPU; high iowait means the database's disk is slow.",
			units.PercentUnit,
			query(
				"1 - avg by (instance) (rate("+
					hostMetric("node_cpu_seconds_total", `mode="idle"`)+rateWin+"))",
				"{{instance}} busy",
			),
			query(
				"avg by (instance) (rate("+
					hostMetric("node_cpu_seconds_total", `mode="iowait"`)+rateWin+"))",
				"{{instance}} iowait",
			),
		).Max(1).Min(0)).
		WithPanel(limited(
			graph(
				"Memory used",
				"Share of the host's memory not available to new allocations. "+
					"Near full, the kernel reclaims page cache, the database "+
					"reads from disk, and the OOM killer may pick Headscale.",
				units.PercentUnit,
				query(
					"1 - "+hostMetric("node_memory_MemAvailable_bytes")+" / "+
						hostMetric("node_memory_MemTotal_bytes"),
					"{{instance}}",
				),
			).Max(1).Min(0),
			worseAbove(0.8, 0.9),
		)).
		WithPanel(limited(
			graph(
				"Disk space used",
				"Share used of each real filesystem. The SQLite database and its "+
					"WAL grow on one of them; a full disk stops every write, and "+
					"Headscale with it.",
				units.PercentUnit,
				query(
					"1 - "+hostMetric("node_filesystem_avail_bytes", realFS)+" / "+
						hostMetric("node_filesystem_size_bytes", realFS),
					"{{instance}} {{mountpoint}}",
				),
			).Max(1).Min(0),
			worseAbove(0.8, 0.9),
		)).
		WithPanel(graph(
			"Disk busy",
			"Share of time each disk had I/O in flight. A disk busy all the "+
				"time makes database commits wait, which shows as node store "+
				"write latency.",
			units.PercentUnit,
			query(
				"rate("+hostMetric("node_disk_io_time_seconds_total")+
					rateWin+")",
				"{{instance}} {{device}}",
			),
		).Max(1).Min(0)).
		WithPanel(graph(
			"Pressure stall",
			"Share of time some task waited for CPU, memory or I/O (Linux "+
				"PSI). Unlike utilisation, it measures waiting: anything "+
				"sustained above a few percent slows Headscale.",
			units.PercentUnit,
			query(
				"rate("+hostMetric("node_pressure_cpu_waiting_seconds_total")+
					rateWin+")",
				"{{instance}} cpu",
			),
			query(
				"rate("+hostMetric("node_pressure_memory_waiting_seconds_total")+
					rateWin+")",
				"{{instance}} memory",
			),
			query(
				"rate("+hostMetric("node_pressure_io_waiting_seconds_total")+
					rateWin+")",
				"{{instance}} io",
			),
		)).
		WithPanel(graph(
			"TCP connections",
			"Established TCP connections and sockets in TIME_WAIT. Every "+
				"connected node holds one to Headscale, or to its reverse "+
				"proxy; a pile of TIME_WAIT is nodes reconnecting over and "+
				"over.",
			units.Short,
			query(hostMetric("node_netstat_Tcp_CurrEstab"), "{{instance}} established"),
			query(hostMetric("node_sockstat_TCP_tw"), "{{instance}} time wait"),
		)).
		WithPanel(graph(
			"Network",
			"Bytes per second through each physical or tunnel interface. Map "+
				"updates leave here; compare with the process's own network "+
				"panel to see what else shares the link.",
			units.BytesPerSecondIEC,
			query(
				"rate("+hostMetric(
					"node_network_receive_bytes_total",
					`device!~"lo|veth.*|docker.*|br-.*|virbr.*"`,
				)+rateWin+")",
				"{{instance}} {{device}} received",
			),
			query(
				"rate("+hostMetric(
					"node_network_transmit_bytes_total",
					`device!~"lo|veth.*|docker.*|br-.*|virbr.*"`,
				)+rateWin+")",
				"{{instance}} {{device}} sent",
			),
		)).
		WithPanel(graph(
			"Load per CPU",
			"Five-minute load average over the host's CPU count. Above 1, "+
				"tasks wait for a CPU; Headscale's latency follows.",
			units.Short,
			query(
				hostMetric("node_load5")+" / on (instance) count by (instance) ("+
					hostMetric("node_cpu_seconds_total", `mode="idle"`)+")",
				"{{instance}}",
			),
		)))
}
