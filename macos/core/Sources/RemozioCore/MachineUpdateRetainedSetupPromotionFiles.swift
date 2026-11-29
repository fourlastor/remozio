import Darwin
import Foundation

/// Reads and publishes only the six files described by the retained publication.
enum MachineUpdateRetainedSetupPromotionFiles {
    typealias Publication = RuntimeRetainedSetupCompletionPublication
    typealias Verify = () throws -> Void

    static func readInLease(_ publication: Publication, file: Publication.File, directory: ProtectedSetupDirectory,
        owner: uid_t, verify: Verify) throws -> Data {
        try requireOwned(owner)
        return try read(artifact(publication, file: file), directory: directory, owner: owner, verify: verify)
    }

    static func replaceInLease(_ publication: Publication, file: Publication.File, directory: ProtectedSetupDirectory,
        owner: uid_t, verify: Verify,
        didStage: (AdministrativeSetupPublication.Stage) throws -> Void = { _ in }) throws {
        try requireOwned(owner)
        let selected = try artifact(publication, file: file)
        try verify()
        try AdministrativeSetupPublication.replaceMachineUpdateConfiguration(selected.selected, expected: selected.previous,
            file: selected.file, directory: directory, owner: owner, verify: verify, didStage: didStage)
        try verify()
        guard try readInLease(publication, file: file, directory: directory, owner: owner, verify: verify) == selected.selected else {
            throw RuntimeActivationError.changedScope
        }
    }

    static func retainSelectedInLease(_ publication: Publication, file: Publication.File, directory: ProtectedSetupDirectory,
        owner: uid_t, verify: Verify) throws {
        try requireOwned(owner)
        let selected = try artifact(publication, file: file)
        guard try readInLease(publication, file: file, directory: directory, owner: owner, verify: verify) == selected.selected else {
            throw RuntimeActivationError.incomplete
        }
        try AdministrativeSetupPublication.retainMachineUpdateConfiguration(selected.selected, file: selected.file,
            directory: directory, owner: owner, verify: verify)
        guard try readInLease(publication, file: file, directory: directory, owner: owner, verify: verify) == selected.selected else {
            throw RuntimeActivationError.changedScope
        }
    }

    static func requireSelectedNative(_ publication: Publication, verify: @escaping Verify = {}) throws {
        try withNativeDirectories(publication) { directory in
            let observation = Publication.Observation(verify: verify, read: { artifact in
                try read(artifact, directory: directory(artifact), owner: 0, verify: verify)
            })
            guard try publication.progress(observation: observation) == .selected else {
                throw RuntimeActivationError.incomplete
            }
        }
    }

    static func withNativeOperations<Value>(_ publication: Publication,
        native: MachineUpdateRetainedSetupPromotionNativeContext.NativeContext, verify: @escaping Verify,
        perform: (Publication.Operations) throws -> Value) throws -> Value {
        try native.requireActive()
        return try withNativeDirectories(publication) { directory in
            func current() throws {
                try native.requireActive()
                try verify()
            }
            let observation = Publication.Observation(verify: current, read: { artifact in
                try read(artifact, directory: directory(artifact), owner: 0, verify: current)
            })
            return try perform(.init(observation: observation, replace: { artifact in
                try current()
                try AdministrativeSetupPublication.replaceMachineUpdateConfiguration(artifact.selected, expected: artifact.previous,
                    file: artifact.file, directory: directory(artifact), owner: 0, verify: current, didStage: { _ in })
            }, retainSelected: { artifact in
                try current()
                try AdministrativeSetupPublication.retainMachineUpdateConfiguration(artifact.selected,
                    file: artifact.file, directory: directory(artifact), owner: 0, verify: current)
            }))
        }
    }

    private static func withNativeDirectories<Value>(_ publication: Publication,
        _ body: (@escaping (Publication.Artifact) throws -> ProtectedSetupDirectory) throws -> Value) throws -> Value {
        guard getuid() == 0, geteuid() == 0 else { throw JournalLeaseError.rootRequired }
        let paths = try RuntimePreparationPaths(accountID: publication.configuration.archive.binding.startupBinding.accountID)
        func open(_ path: String, visibility: ProtectedSetupDirectory.Visibility) throws -> ProtectedSetupDirectory {
            try .init(anchor: "/", relativePath: String(path.dropFirst()), owner: 0,
                visibility: visibility, createIfMissing: false)
        }
        let runtime = try open(paths.privateDirectory, visibility: .privateState)
        defer { runtime.close() }
        let services = try open(paths.serviceDirectory, visibility: .sharedMetadata)
        defer { services.close() }
        let clients = try open(RuntimePreparationPaths.sharedDirectory, visibility: .sharedMetadata)
        defer { clients.close() }
        return try body { artifact in
            let expected = try Self.artifact(publication, file: artifact.kind)
            guard artifact.file.name == expected.file.name, artifact.location == expected.location,
                  artifact.previous == expected.previous, artifact.selected == expected.selected else {
                throw RuntimeActivationError.changedScope
            }
            switch expected.location {
            case .runtime: return runtime
            case .services: return services
            case .clients: return clients
            }
        }
    }

    private static func read(_ artifact: Publication.Artifact, directory: ProtectedSetupDirectory,
        owner: uid_t, verify: Verify) throws -> Data {
        try verify()
        try directory.validate()
        let bytes = try ProtectedServiceConfiguration.read(anchor: directory.path, relativePath: artifact.file.name,
            owner: owner, privateFile: artifact.file.mode == 0o600)
        try AdministrativeSetupPublication.validateRetained(bytes, file: artifact.file, directory: directory,
            owner: owner, verify: verify)
        guard bytes == artifact.previous || bytes == artifact.selected else { throw RuntimeActivationError.changedScope }
        try directory.validate()
        try verify()
        return bytes
    }

    private static func requireOwned(_ owner: uid_t) throws {
        guard owner != 0, getuid() == owner, geteuid() == owner else { throw JournalLeaseError.unsafeMetadata }
    }
    private static func artifact(_ publication: Publication, file: Publication.File) throws -> Publication.Artifact {
        guard publication.artifacts.map(\.kind) == Publication.File.allCases,
              let selected = publication.artifacts.first(where: { $0.kind == file }) else { throw RuntimeActivationError.invalidPlan }
        try selected.file.validate(); return selected
    }
}
