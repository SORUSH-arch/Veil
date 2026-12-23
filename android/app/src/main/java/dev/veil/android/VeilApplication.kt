package dev.veil.android

import android.app.Application
import dev.veil.android.state.VeilController

class VeilApplication : Application() {
    lateinit var controller: VeilController
        private set

    override fun onCreate() {
        super.onCreate()
        controller = VeilController(applicationContext)
    }
}
