package io.github.aeintkyipyarsoe.scamlens

import android.app.Application

class ScamLensApp : Application() {
    val engine by lazy { ScanEngine(this) }
}
