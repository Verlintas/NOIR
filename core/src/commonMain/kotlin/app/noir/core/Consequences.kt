/*
 * NOIR — Android leak audit
 * Copyright (c) 2026 Verlintas
 * SPDX-License-Identifier: MIT
 */
package app.noir.core

/** What revoking a permission can stop working, in plain language. */
data class Consequence(val zh: String, val en: String) {
    fun localized(lang: Lang): String = if (lang == Lang.EN) en else zh
}

object Consequences {

    private val MAP = linkedMapOf(
        "READ_SMS" to Consequence("短信验证码", "SMS verification"),
        "RECEIVE_SMS" to Consequence("短信接收", "SMS receiving"),
        "SEND_SMS" to Consequence("发送短信", "sending SMS"),
        "READ_CONTACTS" to Consequence("联系人同步/好友推荐", "contact sync / friend suggestions"),
        "WRITE_CONTACTS" to Consequence("联系人写入", "writing contacts"),
        "READ_CALL_LOG" to Consequence("通话记录", "call history"),
        "CALL_PHONE" to Consequence("拨号", "placing calls"),
        "ACCESS_FINE_LOCATION" to Consequence("定位/附近/地图", "precise location / nearby / maps"),
        "ACCESS_COARSE_LOCATION" to Consequence("粗略定位", "coarse location"),
        "ACCESS_BACKGROUND_LOCATION" to Consequence("后台定位", "background location"),
        "RECORD_AUDIO" to Consequence("语音输入/录音", "voice input / recording"),
        "CAMERA" to Consequence("拍照/扫码", "camera / QR scanning"),
        "READ_PHONE_STATE" to Consequence("设备标识/电话状态", "device ID / phone state"),
        "READ_PRIVILEGED_PHONE_STATE" to Consequence("设备标识", "device identifiers"),
        "READ_EXTERNAL_STORAGE" to Consequence("文件访问", "file access"),
        "WRITE_EXTERNAL_STORAGE" to Consequence("文件写入", "writing files"),
        "MANAGE_EXTERNAL_STORAGE" to Consequence("全部文件访问", "all-files access"),
        "QUERY_ALL_PACKAGES" to Consequence("应用列表/检测", "installed-app list / detection"),
        "PACKAGE_USAGE_STATS" to Consequence("使用统计", "usage stats"),
        "FOREGROUND_SERVICE_MEDIA_PROJECTION" to Consequence("录屏", "screen capture"),
        "SYSTEM_ALERT_WINDOW" to Consequence("悬浮窗", "overlay"),
        "REQUEST_INSTALL_PACKAGES" to Consequence("应用内安装", "in-app installs"),
        "POST_NOTIFICATIONS" to Consequence("通知", "notifications"),
        "READ_MEDIA_IMAGES" to Consequence("相册图片", "photos"),
        "READ_MEDIA_VIDEO" to Consequence("相册视频", "videos"),
        "READ_MEDIA_AUDIO" to Consequence("音频文件", "audio files"),
        "BODY_SENSORS" to Consequence("传感器", "body sensors"),
        "ACTIVITY_RECOGNITION" to Consequence("运动识别", "activity recognition"),
        "READ_CALENDAR" to Consequence("日历", "calendar"),
        "BLUETOOTH_CONNECT" to Consequence("蓝牙", "Bluetooth"),
        "BLUETOOTH_SCAN" to Consequence("蓝牙扫描", "Bluetooth scanning")
    )

    fun of(permissions: List<String>): List<Consequence> =
        permissions.mapNotNull { MAP[it] }.distinct()
}
