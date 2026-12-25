// Kotlin, Android 8+, capture state shared between service and UI
package com.zesty.capture.service

import kotlinx.coroutines.flow.MutableStateFlow

sealed class CaptureStatus {
    object Idle : CaptureStatus()
    object Starting : CaptureStatus()
    data class Running(val pkg: String, val label: String, val since: Long) : CaptureStatus()
    object Stopping : CaptureStatus()
    data class Failed(val message: String) : CaptureStatus()
}

object CaptureState {
    val status = MutableStateFlow<CaptureStatus>(CaptureStatus.Idle)
}
