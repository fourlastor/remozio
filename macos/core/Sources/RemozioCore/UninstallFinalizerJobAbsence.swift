import Darwin
import Foundation

/// Observes the system domain and protected LaunchDaemons directory before retirement.
enum UninstallFinalizerJobAbsence {
    static func verify(plan: UninstallRemovalPlan) throws {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let accountLabels = plan.effects.compactMap { effect -> String? in
            guard case .stopJob(let job) = effect else { return nil }
            return job.label
        }
        try requireAbsent(sealedLabels: Set(accountLabels + [AdministrativeSetupConfiguration.serviceName]), system: {
            try BoundedNativeCommand.run(executable: "/bin/launchctl", arguments: ["print", "system"],
                maximumOutputBytes: BoundedNativeCommand.maximumLaunchdSystemBytes)
        }, directoryEntries: {
            let directory = try ProtectedSetupDirectory(anchor: "/",
                relativePath: String(InstalledAccountJobManifest.directory.dropFirst()),
                owner: 0, visibility: .sharedMetadata, createIfMissing: false)
            defer { directory.close() }
            return try directory.withSharedDirectory(readDirectory)
        })
    }

    static func requireAbsent(sealedLabels: Set<String>, system: () throws -> BoundedNativeCommand.Result,
                              directoryEntries: () throws -> [String]) throws {
        let loaded = try systemLabels(system())
        let prefix = RuntimePreparationPaths.namespacePrefix
        guard loaded.isDisjoint(with: sealedLabels),
              !loaded.contains(where: { $0.utf8.starts(with: prefix.utf8) }) else {
            throw JournalLeaseError.busy
        }
        let sealedPlists = Set(sealedLabels.map { ($0 + ".plist").lowercased() })
        guard try !directoryEntries().contains(where: { entry in
            let name = entry.lowercased()
            return sealedPlists.contains(name) || name.utf8.starts(with: prefix.utf8)
        }) else { throw UninstallPreviewError.unrecognizedJob }
    }

    private static func systemLabels(_ result: BoundedNativeCommand.Result) throws -> Set<String> {
        guard result.exitCode == 0, result.errorOutput.isEmpty,
              result.output.count <= BoundedNativeCommand.maximumLaunchdSystemBytes,
              let output = String(data: result.output, encoding: .utf8), !output.utf8.contains(0) else {
            throw RuntimeActivationError.unavailable
        }
        let lines = output.split(separator: "\n", omittingEmptySubsequences: false)
        let countField = "\tservice count = "
        let counts = lines.filter { $0.hasPrefix(countField) }
        let headers = lines.indices.filter { lines[$0] == "\tservices = {" }
        guard lines.first == "system = {", lines.suffix(2).elementsEqual(["}", ""]),
              counts.count == 1, let count = Int(counts[0].dropFirst(countField.count)), count >= 0,
              headers.count == 1, let header = headers.first,
              let end = lines[(header + 1)...].firstIndex(of: "\t}"),
              end - header - 1 == count else { throw RuntimeActivationError.unavailable }
        var labels = Set<String>()
        for line in lines[(header + 1)..<end] {
            let columns = line.split(whereSeparator: { $0 == " " || $0 == "\t" })
            guard line.hasPrefix("\t\t"), columns.count == 3,
                  columns[0] == "-" || Int32(columns[0]).map({ $0 >= 0 }) == true,
                  columns[1] == "-" || Int32(columns[1]) != nil || isStatusMarker(columns[1]),
                  !columns[2].unicodeScalars.contains(where: {
                      CharacterSet.whitespacesAndNewlines.contains($0) || CharacterSet.controlCharacters.contains($0)
                  }),
                  !columns[2].contains(where: { $0 == "{" || $0 == "}" || $0 == "\"" }),
                  labels.insert(String(columns[2])).inserted else { throw RuntimeActivationError.unavailable }
        }
        return labels
    }

    /// launchctl prints a short marker such as `(pe)` or `(jt)` in place of some exit statuses.
    private static func isStatusMarker(_ column: Substring) -> Bool {
        column.utf8.count == 4 && column.first == "(" && column.last == ")"
            && column.utf8.dropFirst().dropLast().allSatisfy { (UInt8(ascii: "a")...UInt8(ascii: "z")).contains($0) }
    }

    static func readDirectory(_ directory: Int32) throws -> [String] {
        try directoryNames(directory, pageSize: nil)
    }

    static func readDirectoryPage(_ directory: Int32, size: Int) throws -> [String] {
        guard (1...4096).contains(size) else { throw JournalLeaseError.invalidPath }
        return try directoryNames(directory, pageSize: size)
    }

    private static func directoryNames(_ directory: Int32, pageSize: Int?) throws -> [String] {
        var before = stat(), after = stat()
        guard fstat(directory, &before) == 0 else { throw JournalLeaseError.system(errno) }
        // A fresh file description keeps successive scans independent.
        let scan = openat(directory, ".", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard scan >= 0 else { throw JournalLeaseError.system(errno) }
        guard let stream = fdopendir(scan) else {
            let error = errno
            Darwin.close(scan)
            throw JournalLeaseError.system(error)
        }
        defer { closedir(stream) }
        var names: [String] = []
        while true {
            errno = 0
            guard let entry = readdir(stream) else {
                guard errno == 0 else { throw JournalLeaseError.system(errno) }
                break
            }
            let length = Int(entry.pointee.d_namlen)
            let name = withUnsafePointer(to: &entry.pointee.d_name) {
                $0.withMemoryRebound(to: CChar.self, capacity: length + 1) { String(validatingCString: $0) }
            }
            guard let name, names.count < 4096 else { throw JournalLeaseError.unsafeMetadata }
            if name != "." && name != ".." {
                names.append(name)
                if names.count == pageSize { break }
            }
        }
        guard fstat(directory, &after) == 0 else { throw JournalLeaseError.system(errno) }
        guard before.st_mtimespec.tv_sec == after.st_mtimespec.tv_sec,
              before.st_mtimespec.tv_nsec == after.st_mtimespec.tv_nsec,
              before.st_ctimespec.tv_sec == after.st_ctimespec.tv_sec,
              before.st_ctimespec.tv_nsec == after.st_ctimespec.tv_nsec else {
            throw JournalLeaseError.identityChanged
        }
        return names
    }
}
