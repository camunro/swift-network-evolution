//===----------------------------------------------------------------------===//
//
// This source file is part of the Swift open source project
//
// Copyright (c) 2026 Apple Inc. and the Swift project authors
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
// See CONTRIBUTORS.txt for the list of Swift project authors
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

#if !NETWORK_NO_SWIFT_QUIC
// What a migration strategy can see of the connection.
//
// A strategy only runs once the handshake is confirmed, since neither
// side may migrate before then.
@available(Network 0.1.0, *)
struct MigrationContext: Equatable, Sendable {
    struct PathSnapshot: Equatable {
        // Strategies get value snapshots rather than `QUICPath`, so they cannot change a path.
        let identifier: MultiplexingPathIdentifier
        let state: QUICPathState
        let isPrimary: Bool
        // Higher is preferred; 0 means the path has no priority.
        let priority: Int
        let isLossy: Bool
        let isFallback: Bool

        init(
            identifier: MultiplexingPathIdentifier,
            state: QUICPathState,
            isPrimary: Bool = false,
            priority: Int = 0,
            isLossy: Bool = false,
            isFallback: Bool = false
        ) {
            self.identifier = identifier
            self.state = state
            self.isPrimary = isPrimary
            self.priority = priority
            self.isLossy = isLossy
            self.isFallback = isFallback
        }
    }

    let currentPath: PathSnapshot
    let otherPaths: [PathSnapshot]

    // Whether the connection has nothing in flight, so a path that is not needed yet can wait for
    // data before it is validated.
    var connectionIsIdle = false

    // The path the peer sent its highest-numbered non-probing packet on, if a server has
    // received one.
    var peerPathID: MultiplexingPathIdentifier? = nil
}

// Something that happened to one of the connection's paths. Strategies decide from the context;
// the event only says which path to look at.
@available(Network 0.1.0, *)
enum MigrationEvent: Equatable {
    // Something about the path changed: its state, its route being announced again (which is how
    // a change of primary path arrives), it becoming or no longer being the current path, or the
    // peer moving onto it. Once the handshake is confirmed, every path gets one.
    case pathChanged(MultiplexingPathIdentifier)
    // The peer sent a probing packet, or an older non-probing one, on a path that is not
    // validated yet. Unlike the rest, this is not recorded in the context.
    case peerProbed(MultiplexingPathIdentifier)

    var pathIdentifier: MultiplexingPathIdentifier {
        switch self {
        case .pathChanged(let identifier), .peerProbed(let identifier):
            return identifier
        }
    }
}

// Something a strategy wants done to a path.
//
// Decisions name a path by identifier rather than holding it: an earlier decision can change or
// remove the path, so the connection looks it up again and skips a decision that no longer
// applies.
@available(Network 0.1.0, *)
enum MigrationDecision: Equatable {
    case bringUp(MultiplexingPathIdentifier)
    case assignCID(MultiplexingPathIdentifier)
    case probe(MultiplexingPathIdentifier)
    case migrateTo(MultiplexingPathIdentifier)
    case tearDown(MultiplexingPathIdentifier)
}

// Decides what to do with the connection's paths when one of them changes.
//
// A strategy has no side effects. The connection applies its decisions and reports the changes
// they cause back to it as new events, so a strategy only ever takes one step at a time.
@available(Network 0.1.0, *)
protocol MigrationStrategyProtocol: Equatable {
    func pathEvent(
        _ event: MigrationEvent,
        now: NetworkClock.Instant,
        context: MigrationContext
    ) -> [MigrationDecision]
}

// The strategy a connection uses.
@available(Network 0.1.0, *)
enum MigrationStrategy: Equatable {
    case followPrimary(FollowPrimaryStrategy)
    case followPeer(FollowPeerStrategy)
    case followPriority(FollowPriorityStrategy)

    func pathEvent(
        _ event: MigrationEvent,
        now: NetworkClock.Instant,
        context: MigrationContext
    ) -> [MigrationDecision] {
        switch self {
        case .followPrimary(let strategy):
            return strategy.pathEvent(event, now: now, context: context)
        case .followPeer(let strategy):
            return strategy.pathEvent(event, now: now, context: context)
        case .followPriority(let strategy):
            return strategy.pathEvent(event, now: now, context: context)
        }
    }
}

// Keeps a client on the primary path.
//
// The client brings up only the primary path, then assigns it a CID, probes it, and migrates to
// it once it is validated. A validated path that is not primary stays up, so the client can go
// back to it without probing again.
@available(Network 0.1.0, *)
struct FollowPrimaryStrategy: MigrationStrategyProtocol {
    func pathEvent(
        _ event: MigrationEvent,
        now: NetworkClock.Instant,
        context: MigrationContext
    ) -> [MigrationDecision] {
        let currentPath = context.currentPath
        if currentPath.isPrimary, !currentPath.state.isUnusable {
            return []
        }
        guard let primary = context.otherPaths.first(where: { $0.isPrimary && !$0.state.isUnusable }) else {
            return []
        }
        switch primary.state {
        case .routeAvailable:
            // Connect once per announcement; repeating it for unrelated events cannot help a
            // route that is still coming up.
            if event.pathIdentifier == primary.identifier {
                return [.bringUp(primary.identifier)]
            }
            return []
        case .routeEstablished:
            return [.assignCID(primary.identifier)]
        case .cidAssigned:
            return [.probe(primary.identifier)]
        case .validated:
            return [.migrateTo(primary.identifier)]
        case .probing, .invalid, .unreachable, .closing, .routeUnavailable:
            return []
        }
    }
}

// Keeps a client on the best path it can use: the primary path the system advises, or a path with a higher priority.
//
// - The client stays while its path is usable and not lossy, and is primary, or paths have priorities (which then
//   decide between paths, not which is primary), or is the path the system advised falling back to, and no usable
//   path has a higher priority. The policy decides whether a higher priority is worth moving for.
// - Otherwise a path is a candidate if it is primary, has a higher priority, or the current path cannot be relied
//   on. Candidates rank by not being lossy, then by being primary (unless priorities decide), then by priority: a
//   path with a priority ranks above one without, even a negative one, which makes it a fallback for when the
//   current path goes away.
// - The client moves to the best validated candidate that improves on its path, even when a better one is still
//   coming up: it can move again once that one validates.
// - Otherwise it brings up the best candidate, assigns it a CID and probes it. A path nothing needs yet waits until
//   the connection has data to send, or the current path stops being reliable. With `probeSimultaneously` every
//   candidate of the best priority comes up at once, and the client moves to whichever validates first.
// - A path the system advises falling back to is always a candidate, and the client stays on it until the advice
//   is withdrawn.
// - A validated path the client leaves stays up, so it can go back to it without probing again.
@available(Network 0.1.0, *)
struct FollowPriorityStrategy: MigrationStrategyProtocol {
    // What this connection's multipath service lets the client do beyond staying on the system's primary path.
    struct Policy: Equatable {
        // Move to a path with a higher priority than the current one.
        var movesToHigherPriority: Bool
        // Bring up a path that is not primary, and so costs a socket and probes, when the current path is unreliable.
        var probesNonPrimaryPaths: Bool
        // Treat a path that keeps losing packets as a reason to move.
        var movesOffLossyPaths: Bool
        // Bring up and probe every candidate path of the best priority at once, instead of one at a time.
        var probeSimultaneously = false
    }

    var policy: Policy

    // Without a multipath service to say otherwise, every path of the best priority is brought up at once.
    init(
        policy: Policy = Policy(
            movesToHigherPriority: true,
            probesNonPrimaryPaths: true,
            movesOffLossyPaths: true,
            probeSimultaneously: true
        )
    ) {
        self.policy = policy
    }

    // The client of a multipath service that migrates, or nil for one that does not (`.disabled`), which has no
    // strategy at all. Handover also moves for priority, and interactive also probes paths that are not primary and
    // moves off lossy ones. The other services (aggregate, target based and pure handover) do neither.
    init?(service: Parameters.MultipathServiceType, probeSimultaneously: Bool = false) {
        switch service {
        case .disabled:
            return nil
        case .handover:
            policy = Policy(movesToHigherPriority: true, probesNonPrimaryPaths: false, movesOffLossyPaths: false)
        case .interactive:
            policy = Policy(movesToHigherPriority: true, probesNonPrimaryPaths: true, movesOffLossyPaths: true)
        case .aggregate, .targetBased, .pureHandover:
            policy = Policy(movesToHigherPriority: false, probesNonPrimaryPaths: false, movesOffLossyPaths: false)
        }
        policy.probeSimultaneously = probeSimultaneously
    }

    func pathEvent(
        _ event: MigrationEvent,
        now: NetworkClock.Instant,
        context: MigrationContext
    ) -> [MigrationDecision] {
        let currentPath = context.currentPath
        let currentIsUnreliable = currentPath.state.isUnusable || currentPath.isLossy
        let usablePaths = context.otherPaths.filter { !$0.state.isUnusable }
        // Once any path has a priority, priorities decide between paths instead of the system's advice about which is
        // primary. When no path has a priority any more, this is false again.
        let prioritiesDecide = currentPath.priority != 0 || context.otherPaths.contains { $0.priority != 0 }
        let hasBetterPath =
            policy.movesToHigherPriority
            && usablePaths.contains { !$0.isLossy && $0.priority > currentPath.priority }
        let hasPrimaryPath =
            !currentIsUnreliable
            // A path the system advised falling back to is where the client stays until the advice is withdrawn;
            // the primary path it left is not a reason to go back
            && (currentPath.isPrimary || currentPath.isFallback || prioritiesDecide)
            && !hasBetterPath

        var candidates: [MigrationContext.PathSnapshot] = []
        var fallbackPath: MigrationContext.PathSnapshot?
        for path in usablePaths {
            if path.isFallback {
                if fallbackPath == nil {
                    fallbackPath = path
                }
                continue
            }
            guard path.isPrimary || currentIsUnreliable || hasBetterPath else {
                continue
            }
            // Bringing up a path that is not primary costs a socket and probes, which only an
            // interactive connection, or one that follows priorities, wants.
            if path.state == .routeAvailable, !path.isPrimary, !policy.probesNonPrimaryPaths,
                !prioritiesDecide, path.priority <= currentPath.priority
            {
                continue
            }
            candidates.append(path)
        }

        // Which path the system calls primary stops mattering once priorities decide
        let ignorePrimary = prioritiesDecide || hasBetterPath

        if !hasPrimaryPath {
            if let validated = best(of: candidates.filter { $0.state.isValidated }, ignorePrimary: ignorePrimary),
                currentPath.state.isUnusable || Self.prefers(validated, over: currentPath, ignorePrimary: ignorePrimary)
            {
                return [.migrateTo(validated.identifier)]
            }
            let unvalidated = candidates.filter { !$0.state.isValidated }
            let decisions: [MigrationDecision]
            if policy.probeSimultaneously {
                decisions = probeTogether(
                    unvalidated,
                    event: event,
                    current: currentPath,
                    context: context,
                    ignorePrimary: ignorePrimary
                )
            } else if let target = best(of: unvalidated, ignorePrimary: ignorePrimary) {
                decisions = step(target, event: event, current: currentPath, context: context).map { [$0] } ?? []
            } else {
                decisions = []
            }
            if !decisions.isEmpty {
                return decisions
            }
        }

        if let fallbackPath {
            if fallbackPath.state.isValidated {
                return [.migrateTo(fallbackPath.identifier)]
            }
            return step(fallbackPath, event: event, current: currentPath, context: context).map { [$0] } ?? []
        }
        return []
    }

    // Whether `path` is better than `other`: not lossy, then primary (unless priorities decide), then a higher
    // priority. `ranked` decides how priorities compare: by `ranks(_:above:)`, for choosing among candidates, or by
    // value, for whether a candidate improves on the current path.
    static func prefers(
        _ path: MigrationContext.PathSnapshot,
        over other: MigrationContext.PathSnapshot,
        ignorePrimary: Bool,
        ranked: Bool = false
    ) -> Bool {
        if path.isLossy != other.isLossy {
            return !path.isLossy
        }
        if !ignorePrimary, path.isPrimary != other.isPrimary {
            return path.isPrimary
        }
        return ranked ? Self.ranks(path, above: other) : path.priority > other.priority
    }

    // A path with a priority ranks above one without, even when the priority is negative; otherwise the higher
    // priority wins. A negative priority therefore never takes over from a path without one when that path is fine,
    // which makes it a fallback for when the current path goes away.
    private static func ranks(
        _ path: MigrationContext.PathSnapshot,
        above other: MigrationContext.PathSnapshot
    ) -> Bool {
        if (path.priority == 0) != (other.priority == 0) {
            return other.priority == 0
        }
        return path.priority > other.priority
    }

    // Brings every candidate of the best priority up at once, and moves to whichever validates first.
    // - Every candidate whose route is established gets a CID and is probed.
    // - While no candidate of another priority is coming up, every available candidate of the best priority is
    //   brought up. One of that priority being announced while others of it are coming up is brought up too; any
    //   other waits.
    private func probeTogether(
        _ paths: [MigrationContext.PathSnapshot],
        event: MigrationEvent,
        current: MigrationContext.PathSnapshot,
        context: MigrationContext,
        ignorePrimary: Bool
    ) -> [MigrationDecision] {
        var decisions: [MigrationDecision] = []
        var comingUp: [MigrationContext.PathSnapshot] = []
        for path in paths {
            switch path.state {
            case .routeEstablished:
                if shouldProbeNow(path, current: current, context: context) {
                    decisions.append(.assignCID(path.identifier))
                }
                comingUp.append(path)
            case .cidAssigned:
                decisions.append(.probe(path.identifier))
                comingUp.append(path)
            case .probing:
                comingUp.append(path)
            default:
                break
            }
        }

        let available = paths.filter { $0.state == .routeAvailable }
        guard let target = best(of: available, ignorePrimary: ignorePrimary) else {
            return decisions
        }
        if let leading = best(of: comingUp, ignorePrimary: ignorePrimary), leading.priority != target.priority {
            return decisions
        }
        let targets = available.filter { $0.priority == target.priority }

        // Another route being announced again cannot change which path to bring up, and asking again cannot help a
        // route that is still coming up.
        let identifier = event.pathIdentifier
        if !targets.contains(where: { $0.identifier == identifier }),
            context.otherPaths.contains(where: { $0.identifier == identifier && $0.state == .routeAvailable })
        {
            return decisions
        }
        return decisions + targets.map { .bringUp($0.identifier) }
    }

    private func best(of paths: [MigrationContext.PathSnapshot], ignorePrimary: Bool) -> MigrationContext.PathSnapshot?
    {
        var best: MigrationContext.PathSnapshot?
        for path in paths
        where best.map({ Self.prefers(path, over: $0, ignorePrimary: ignorePrimary, ranked: true) }) ?? true {
            best = path
        }
        return best
    }

    // The next step toward validating `path`, if there is one to take now.
    private func step(
        _ path: MigrationContext.PathSnapshot,
        event: MigrationEvent,
        current: MigrationContext.PathSnapshot,
        context: MigrationContext
    ) -> MigrationDecision? {
        switch path.state {
        case .routeAvailable:
            // Connect once per announcement; repeating it for unrelated events cannot help a
            // route that is still coming up.
            return event.pathIdentifier == path.identifier ? .bringUp(path.identifier) : nil
        case .routeEstablished:
            // A path nothing needs yet waits until the connection has data to send, or the current
            // path stops being reliable.
            return shouldProbeNow(path, current: current, context: context) ? .assignCID(path.identifier) : nil
        case .cidAssigned:
            return .probe(path.identifier)
        case .validated:
            return .migrateTo(path.identifier)
        case .probing, .invalid, .unreachable, .closing, .routeUnavailable:
            return nil
        }
    }

    private func shouldProbeNow(
        _ path: MigrationContext.PathSnapshot,
        current: MigrationContext.PathSnapshot,
        context: MigrationContext
    ) -> Bool {
        (!context.connectionIsIdle && (path.isPrimary || path.isFallback))
            || current.state.isUnusable
            || current.isLossy
            || path.priority > current.priority
    }
}

// Keeps a server on the path the peer last sent a non-probing packet on.
//
// - A path whose route becomes available is brought up.
// - A path the peer sends a probing packet on is given a CID, and validated once it has one.
// - The path the peer sends its highest-numbered non-probing packet on is given a CID and
//   validated, and the server moves to it as soon as validation starts. A server that permits the
//   peer to migrate MUST send to its new address, which it does under the anti-amplification
//   limit until the address is validated (RFC 9000 9.3).
// - Until the path it moved to is validated, the server keeps the validated path it left. If that
//   validation fails, or the path goes away, the server goes back (RFC 9000 9.3.2). If the peer
//   goes back first, the server follows it there.
// - Once the server is on a validated path the peer is using, it has no use for any other path,
//   including one the peer is still probing.
@available(Network 0.1.0, *)
struct FollowPeerStrategy: MigrationStrategyProtocol {
    func pathEvent(
        _ event: MigrationEvent,
        now: NetworkClock.Instant,
        context: MigrationContext
    ) -> [MigrationDecision] {
        var decisions: [MigrationDecision] = []

        // Bring up the route the event is about. If the peer used it, give it a CID, and probe it
        // once it has one; the peer's own path is handled below.
        let identifier = event.pathIdentifier
        if let path = context.otherPaths.first(where: { $0.identifier == identifier }) {
            switch path.state {
            case .routeAvailable:
                decisions.append(.bringUp(identifier))
            case .routeEstablished where event == .peerProbed(identifier) && identifier != context.peerPathID:
                decisions.append(.assignCID(identifier))
            case .cidAssigned where identifier != context.peerPathID:
                decisions.append(.probe(identifier))
            default:
                break
            }
        }

        var followsPeer = false
        if let peerPathID = context.peerPathID,
            let peerPath = context.otherPaths.first(where: { $0.identifier == peerPathID })
        {
            switch peerPath.state {
            case .routeEstablished:
                decisions.append(.assignCID(peerPathID))
            case .cidAssigned:
                decisions.append(.probe(peerPathID))
            case .probing, .validated:
                decisions.append(.migrateTo(peerPathID))
                followsPeer = true
            default:
                break
            }
        }
        guard !followsPeer else {
            return decisions
        }

        let currentPath = context.currentPath
        if currentPath.state.isUnusable {
            if let fallback = context.otherPaths.first(where: { $0.state.isValidated }) {
                decisions.append(.migrateTo(fallback.identifier))
            }
        } else if event == .pathChanged(currentPath.identifier), currentPath.state.isValidated,
            context.peerPathID == currentPath.identifier
        {
            // Only for an event about the current path, such as it validating or the server moving
            // to it. An event about another path can be the peer starting to probe it, and that
            // path has to stay up.
            decisions += context.otherPaths.map { .tearDown($0.identifier) }
        }
        return decisions
    }
}
#endif
