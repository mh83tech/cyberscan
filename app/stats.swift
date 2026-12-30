// Numbers for the menu bar panel. Read straight from macOS, and only while the panel is open.
import Foundation
import IOKit.ps

final class Stats {
    private var lastCPU: (busy: UInt64, total: UInt64)?
    private var lastNet: (down: UInt64, up: UInt64, at: Date)?
    private var counters: [String: (down: UInt32, up: UInt32)] = [:]
    private var down: UInt64 = 0, up: UInt64 = 0

    func reset() { lastCPU = nil; lastNet = nil; counters = [:] }

    func read() -> [String: Any] {
        var out: [String: Any] = [:]
        if let cpu = cpu() { out["cpu"] = cpu }
        if let memory = memory() { out["memory"] = memory }
        if let disk = disk() { out["disk"] = disk }
        if let battery = battery() { out["battery"] = battery }
        if let network = network() { out["network"] = network }
        out["heat"] = [.nominal: "Normal", .fair: "Warm", .serious: "Hot", .critical: "Very hot"][ProcessInfo.processInfo.thermalState] ?? "Normal"
        return out
    }

    // Share of all cores in use since the last reading.
    private func cpu() -> Int? {
        var info = host_cpu_load_info(), size = mach_msg_type_number_t(MemoryLayout<host_cpu_load_info>.stride / MemoryLayout<integer_t>.stride)
        let ok = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(size)) { host_statistics(mach_host_self(), HOST_CPU_LOAD_INFO, $0, &size) }
        }
        guard ok == KERN_SUCCESS else { return nil }
        let busy = UInt64(info.cpu_ticks.0) + UInt64(info.cpu_ticks.1) + UInt64(info.cpu_ticks.3), total = busy + UInt64(info.cpu_ticks.2)
        defer { lastCPU = (busy, total) }
        guard let last = lastCPU, total > last.total, busy >= last.busy else { return nil }
        return Int((Double(busy - last.busy) / Double(total - last.total) * 100).rounded())
    }

    private func memory() -> [String: Double]? {
        var info = vm_statistics64(), size = mach_msg_type_number_t(MemoryLayout<vm_statistics64>.stride / MemoryLayout<integer_t>.stride)
        let ok = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(size)) { host_statistics64(mach_host_self(), HOST_VM_INFO64, $0, &size) }
        }
        guard ok == KERN_SUCCESS else { return nil }
        // The same sum Activity Monitor calls Memory Used: app memory, wired and compressed.
        let pages = Double(info.internal_page_count) - Double(info.purgeable_count) + Double(info.wire_count) + Double(info.compressor_page_count)
        return ["used": pages * Double(vm_kernel_page_size) / 1_073_741_824, "total": Double(ProcessInfo.processInfo.physicalMemory) / 1_073_741_824]
    }

    private func disk() -> [String: Double]? {
        let home = URL(fileURLWithPath: NSHomeDirectory())
        guard let v = try? home.resourceValues(forKeys: [.volumeAvailableCapacityForImportantUsageKey, .volumeTotalCapacityKey]),
              let free = v.volumeAvailableCapacityForImportantUsage, let total = v.volumeTotalCapacity else { return nil }
        return ["free": Double(free) / 1e9, "total": Double(total) / 1e9]
    }

    private func battery() -> [String: Any]? {
        guard let info = IOPSCopyPowerSourcesInfo()?.takeRetainedValue(), let list = IOPSCopyPowerSourcesList(info)?.takeRetainedValue() as? [CFTypeRef] else { return nil }
        for source in list {
            guard let d = IOPSGetPowerSourceDescription(info, source)?.takeUnretainedValue() as? [String: Any], d[kIOPSTypeKey] as? String == kIOPSInternalBatteryType,
                  let now = d[kIOPSCurrentCapacityKey] as? Int, let most = d[kIOPSMaxCapacityKey] as? Int, most > 0 else { continue }
            return ["percent": now * 100 / most, "plugged": d[kIOPSPowerSourceStateKey] as? String == kIOPSACPowerValue, "charging": d[kIOPSIsChargingKey] as? Bool ?? false]
        }
        return nil
    }

    // Bytes a second on the real network adapters. The system counters are 32 bit and wrap, so add up the differences.
    private func network() -> [String: Double]? {
        var first: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&first) == 0 else { return nil }
        defer { freeifaddrs(first) }
        var item = first
        while let row = item {
            let a = row.pointee
            if a.ifa_addr?.pointee.sa_family == UInt8(AF_LINK), let data = a.ifa_data?.assumingMemoryBound(to: if_data.self).pointee {
                let name = String(cString: a.ifa_name)
                if name.hasPrefix("en") {
                    if let old = counters[name] {
                        down += UInt64(data.ifi_ibytes &- old.down)
                        up += UInt64(data.ifi_obytes &- old.up)
                    }
                    counters[name] = (data.ifi_ibytes, data.ifi_obytes)
                }
            }
            item = a.ifa_next
        }
        let now = Date()
        defer { lastNet = (down, up, now) }
        guard let last = lastNet else { return nil }
        let seconds = max(0.1, now.timeIntervalSince(last.at))
        return ["down": Double(down - last.down) / seconds, "up": Double(up - last.up) / seconds]
    }
}
