package io.github.aeintkyipyarsoe.tellbait

import android.app.Application

class TellbaitApp : Application() {
    val engine by lazy { ScanEngine(this) }
}
