plugins { alias(libs.plugins.kotlin.multiplatform) }

kotlin {
    jvmToolchain(21)
    jvm()
    iosArm64()
    iosSimulatorArm64()

    sourceSets {
        commonTest {
            kotlin.srcDir(layout.buildDirectory.dir("generated/commonTestVectors"))
            dependencies {
                implementation(kotlin("test"))
                implementation(libs.kotlinx.serialization.json)
            }
        }
        jvmTest.dependencies {
            implementation(kotlin("test-junit"))
            implementation(libs.junit)
        }
    }
}

// Native tests cannot read files through system properties, so the vectors they need become Kotlin sources.
// A vector change regenerates the source and invalidates every test task that compiles it.
val commonTestVectors = mapOf(
    "cborSubset" to "protocol/vectors/cbor-subset-v1.json",
    "pairingExpiryReceipt" to "protocol/vectors/pairing-expiry-receipt-v1.json",
    "pairingRecoveryFrames" to "protocol/vectors/pairing-recovery-frames-v1.json",
    "pairingInvitation" to "protocol/vectors/pairing-invitation-v1.json",
    "pairingInvitationV2" to "protocol/vectors/pairing-invitation-v2.json",
    "pairingReceipt" to "protocol/vectors/pairing-receipt-v1.json",
    "pairingSetup" to "protocol/vectors/pairing-setup-v1.json",
    "pairingDecisionProof" to "protocol/vectors/pairing-decision-proof-v1.json",
    "pairing" to "protocol/vectors/pairing-v1.json",
    "approvalSignatures" to "protocol/vectors/approval-signatures-v1.json",
)
val generateCommonTestVectors by tasks.registering {
    val sources = commonTestVectors.mapValues { rootProject.layout.projectDirectory.file(it.value) }
    val output = layout.buildDirectory.file("generated/commonTestVectors/dev/remozio/protocol/TestVectors.kt")
    inputs.files(sources.values)
    outputs.file(output)
    doLast {
        val body = sources.entries.joinToString("\n") { (name, file) ->
            val text = file.asFile.readText()
            check(text.isNotBlank()) { "Empty vector file ${file.asFile}" }
            // Chunked raw strings keep each constant small and need no escaping beyond the dollar sign.
            val chunks = text.chunked(8_000).joinToString(",\n        ") {
                "\"\"\"" + it.replace("$", "\${'$'}") + "\"\"\""
            }
            "    val $name: String = listOf(\n        $chunks,\n    ).joinToString(\"\")"
        }
        output.get().asFile.apply { parentFile.mkdirs() }.writeText(
            "package dev.remozio.protocol\n\n/** Generated from protocol/vectors. Do not edit. */\ninternal object TestVectors {\n$body\n}\n")
    }
}
tasks.matching { it.name.startsWith("compileTestKotlin") || it.name == "compileTestKotlinJvm" }
    .configureEach { dependsOn(generateCommonTestVectors) }

// The JVM tests keep their file-based vector wiring.
tasks.named<Test>("jvmTest") {
    useJUnit()
    val commandCarrierVectors = rootProject.layout.projectDirectory.file("protocol/vectors/command-carriers-v1.json")
    inputs.file(commandCarrierVectors)
    systemProperty("remozio.commandCarrierVectors", commandCarrierVectors.asFile.absolutePath)
    val schedulingV2Vectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-update-scheduling-v2.json")
    inputs.file(schedulingV2Vectors)
    systemProperty("remozio.phoneUpdateSchedulingV2Vectors", schedulingV2Vectors.asFile.absolutePath)
    val tooLateVectors = rootProject.layout.projectDirectory.file("protocol/vectors/update-scheduling-too-late-v1.json")
    inputs.file(tooLateVectors)
    systemProperty("remozio.updateSchedulingTooLateVectors", tooLateVectors.asFile.absolutePath)
    val progressFrameVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-update-progress-v1.json")
    inputs.file(progressFrameVectors)
    systemProperty("remozio.phoneUpdateProgressVectors", progressFrameVectors.asFile.absolutePath)
    val updateChallengeVectors = rootProject.layout.projectDirectory.file("protocol/vectors/root-update-scheduling-challenge-v1.json")
    inputs.file(updateChallengeVectors)
    systemProperty("remozio.updateSchedulingChallengeVectors", updateChallengeVectors.asFile.absolutePath)
    val updateChannelVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-update-scheduling-v1.json")
    inputs.file(updateChannelVectors)
    systemProperty("remozio.phoneUpdateSchedulingVectors", updateChannelVectors.asFile.absolutePath)
    val updateStatusVectors = rootProject.layout.projectDirectory.file("protocol/vectors/update-scheduling-status-v1.json")
    inputs.file(updateStatusVectors)
    systemProperty("remozio.updateSchedulingStatusVectors", updateStatusVectors.asFile.absolutePath)
    val progressVectors = rootProject.layout.projectDirectory.file("protocol/vectors/update-scheduling-progress-v1.json")
    inputs.file(progressVectors)
    systemProperty("remozio.updateSchedulingProgressVectors", progressVectors.asFile.absolutePath)
    val updateSchedulingVectors = rootProject.layout.projectDirectory.file("protocol/vectors/update-scheduling-v1.json")
    inputs.file(updateSchedulingVectors)
    systemProperty("remozio.updateSchedulingVectors", updateSchedulingVectors.asFile.absolutePath)
    val pushRecoveryVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-push-recovery-v2.json")
    inputs.file(pushRecoveryVectors)
    systemProperty("remozio.pushRecoveryVectors", pushRecoveryVectors.asFile.absolutePath)
    val phoneRelayVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-relay-v1.json")
    inputs.file(phoneRelayVectors)
    systemProperty("remozio.phoneRelayVectors", phoneRelayVectors.asFile.absolutePath)
    val pushRegistrationVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-push-registration-v1.json")
    inputs.file(pushRegistrationVectors)
    systemProperty("remozio.pushRegistrationVectors", pushRegistrationVectors.asFile.absolutePath)
    val gatewaySubmissionVectors = rootProject.layout.projectDirectory.file("protocol/vectors/gateway-submission-v1.json")
    inputs.file(gatewaySubmissionVectors)
    systemProperty("remozio.gatewaySubmissionVectors", gatewaySubmissionVectors.asFile.absolutePath)
    val snapshotVectors = rootProject.layout.projectDirectory.file("protocol/vectors/pending-snapshot-v1.json")
    inputs.file(snapshotVectors)
    systemProperty("remozio.pendingSnapshotVectors", snapshotVectors.asFile.absolutePath)
    val receiptVectors = rootProject.layout.projectDirectory.file("protocol/vectors/pairing-receipt-v1.json")
    inputs.file(receiptVectors)
    systemProperty("remozio.pairingReceiptVectors", receiptVectors.asFile.absolutePath)
    val setupVectors = rootProject.layout.projectDirectory.file("protocol/vectors/pairing-setup-v1.json")
    inputs.file(setupVectors)
    systemProperty("remozio.pairingSetupVectors", setupVectors.asFile.absolutePath)
    val invitationVectors = rootProject.layout.projectDirectory.file("protocol/vectors/pairing-invitation-v1.json")
    inputs.file(invitationVectors)
    systemProperty("remozio.invitationVectors", invitationVectors.asFile.absolutePath)
    val pairingVectors = rootProject.layout.projectDirectory.file("protocol/vectors/pairing-v1.json")
    inputs.file(pairingVectors)
    systemProperty("remozio.pairingVectors", pairingVectors.asFile.absolutePath)
    val channelVectors = rootProject.layout.projectDirectory.file("protocol/vectors/channel-negotiation-v1.json")
    inputs.file(channelVectors)
    systemProperty("remozio.channelVectors", channelVectors.asFile.absolutePath)
    val phoneAuditVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-audit-v1.json")
    inputs.file(phoneAuditVectors)
    systemProperty("remozio.phoneAuditVectors", phoneAuditVectors.asFile.absolutePath)
    val phoneRoutingVectors = rootProject.layout.projectDirectory.file("protocol/vectors/phone-routing-v1.json")
    inputs.file(phoneRoutingVectors)
    systemProperty("remozio.phoneRoutingVectors", phoneRoutingVectors.asFile.absolutePath)
    val routingVectors = rootProject.layout.projectDirectory.file("protocol/vectors/routing-away-v1.json")
    inputs.file(routingVectors)
    systemProperty("remozio.routingVectors", routingVectors.asFile.absolutePath)
    val pushDataVectors = rootProject.layout.projectDirectory.file("protocol/vectors/push-data-v1.json")
    inputs.file(pushDataVectors)
    systemProperty("remozio.pushDataVectors", pushDataVectors.asFile.absolutePath)
    val gatewayRecipientVectors = rootProject.layout.projectDirectory.file("protocol/vectors/gateway-recipient-v1.json")
    inputs.file(gatewayRecipientVectors)
    systemProperty("remozio.gatewayRecipientVectors", gatewayRecipientVectors.asFile.absolutePath)
    val gatewayTokenVectors = rootProject.layout.projectDirectory.file("protocol/vectors/gateway-token-v1.json")
    inputs.file(gatewayTokenVectors)
    systemProperty("remozio.gatewayTokenVectors", gatewayTokenVectors.asFile.absolutePath)
    val auditHistoryVectors = rootProject.layout.projectDirectory.file("protocol/vectors/audit-history-status-v1.json")
    inputs.file(auditHistoryVectors)
    systemProperty("remozio.auditHistoryVectors", auditHistoryVectors.asFile.absolutePath)
    val auditBatchVectors = rootProject.layout.projectDirectory.file("protocol/vectors/audit-batches-v1.json")
    inputs.file(auditBatchVectors)
    systemProperty("remozio.auditBatchVectors", auditBatchVectors.asFile.absolutePath)
    val auditVectors = rootProject.layout.projectDirectory.file("protocol/vectors/audit-metadata-v1.json")
    inputs.file(auditVectors)
    systemProperty("remozio.auditVectors", auditVectors.asFile.absolutePath)
    val vectors = rootProject.layout.projectDirectory.file("protocol/vectors/cbor-subset-v1.json")
    val actionVectors = rootProject.layout.projectDirectory.file("protocol/vectors/action-policy-v1.json")
    val lifecycleVectors = rootProject.layout.projectDirectory.file("protocol/vectors/lifecycle-v1.json")
    val signingVectors = rootProject.layout.projectDirectory.file("protocol/vectors/signing-input-v1.json")
    val signatureVectors = rootProject.layout.projectDirectory.file("protocol/vectors/approval-signatures-v1.json")
    val decisionVectors = rootProject.layout.projectDirectory.file("protocol/vectors/decision-payload-v1.json")
    val requestVectors = rootProject.layout.projectDirectory.file("protocol/vectors/issued-request-v1.json")
    val statusVectors = rootProject.layout.projectDirectory.file("protocol/vectors/request-status-v1.json")
    systemProperty("remozio.statusVectors", statusVectors.asFile.absolutePath)
    val commandVectors = rootProject.layout.projectDirectory.file("protocol/vectors/command-capture-v1.json")
    systemProperty("remozio.commandVectors", commandVectors.asFile.absolutePath)
    val commandVectors2 = rootProject.layout.projectDirectory.file("protocol/vectors/command-capture-v2.json")
    systemProperty("remozio.commandVectors2", commandVectors2.asFile.absolutePath)
    val commandVectors4 = rootProject.layout.projectDirectory.file("protocol/vectors/command-capture-v4.json")
    inputs.file(commandVectors4)
    systemProperty("remozio.commandVectors4", commandVectors4.asFile.absolutePath)
    val commandVectors3 = rootProject.layout.projectDirectory.file("protocol/vectors/command-capture-v3.json")
    systemProperty("remozio.commandVectors3", commandVectors3.asFile.absolutePath)
    inputs.files(commandVectors3, commandVectors2, statusVectors, commandVectors, vectors, actionVectors, lifecycleVectors, signingVectors, signatureVectors, decisionVectors, requestVectors)
    systemProperty("remozio.requestVectors", requestVectors.asFile.absolutePath)
    systemProperty("remozio.decisionVectors", decisionVectors.asFile.absolutePath)
    systemProperty("remozio.signatureVectors", signatureVectors.asFile.absolutePath)
    systemProperty("remozio.signingVectors", signingVectors.asFile.absolutePath)
    systemProperty("remozio.lifecycleVectors", lifecycleVectors.asFile.absolutePath)
    systemProperty("remozio.actionVectors", actionVectors.asFile.absolutePath)
    systemProperty("remozio.vectors", vectors.asFile.absolutePath)
}
