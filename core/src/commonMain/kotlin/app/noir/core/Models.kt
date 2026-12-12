package app.noir.core

/** A connected Android device as reported by `adb devices -l`. */
data class Device(
    val serial: String,
    val state: String,
    val model: String = "",
    val product: String = ""
)

/** Environment details that make a report reproducible. */
data class ReportMeta(
    val tool: String = "",
    val host: String = "",
    val android: String = "",
    val sdk: String = "",
    val build: String = "",
    val fingerprint: String = "",
    val user: String = "",
    val generatedAt: String = "",
    val minScore: Int? = null,
    val limit: Int? = null
)

/** One installed application, reduced to what matters for a leak audit. */
data class AppEntry(
    val pkg: String,
    val uid: String,
    val isSystem: Boolean,
    val debuggable: Boolean,
    val installer: String?,
    val permissions: List<String>,
    val endpoints: List<String>,
    val score: Int,
    val category: Category = Category.OTHER,
    val vendor: String? = null,
    val sharedUid: String? = null,
    /** versionName declared by the package, when the device reports it. */
    val versionName: String? = null,
    val versionCode: String? = null,
    /** Sensitive permissions actually granted to this package itself. */
    val grantedPermissions: List<String> = emptyList(),
    /** Sensitive permissions granted to the shared UID, usable by this package. */
    val uidPermissions: List<String> = emptyList(),
    /** True when endpoint extraction hit URL_LIMIT and may be incomplete. */
    val endpointsTruncated: Boolean = false
) {
    val uploadEndpoints: List<String> get() = endpoints.filter { url ->
        Rules.isUpload(url) || Exposure.hostOf(url)?.let { host ->
            !Domains.isIgnored(host) && !Domains.isTestHost(host) &&
                Domains.classify(host) == DomainClass.TRACKER
        } == true
    }
    val commandEndpoints: List<String> get() = endpoints.filter { Rules.isCommand(it) }

    /** Data categories this app can read. */
    val dataTypes: Set<DataType> get() = Exposure.dataTypes(permissions)

    /** Data categories + the hosts they could reach. Empty when nothing uploads. */
    val leaks: Map<DataType, List<String>> get() = Exposure.leaks(this)
}
