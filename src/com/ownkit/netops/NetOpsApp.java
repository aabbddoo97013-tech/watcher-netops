package com.ownkit.netops;

import android.app.Application;
import android.content.Context;

/** Application context holder for sensor tools (WiFi/BLE/PackageManager). */
public class NetOpsApp extends Application {
    private static NetOpsApp instance;

    @Override public void onCreate() {
        super.onCreate();
        instance = this;
    }

    public static Context context() {
        if (instance != null) return instance;
        // fallback: try activity thread
        try {
            Class<?> at = Class.forName("android.app.ActivityThread");
            Object cur = at.getMethod("currentApplication").invoke(null);
            if (cur instanceof Context) return (Context) cur;
        } catch (Throwable ignored) {}
        return null;
    }
}
