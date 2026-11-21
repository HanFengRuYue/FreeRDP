/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Android JNI Callback Helpers
 *
 * Copyright 2011-2013 Thincast Technologies GmbH, Author: Martin Fleisz
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include <freerdp/config.h>

#include <stdio.h>
#include <string.h>

#include "android_jni_callback.h"
#include "android_freerdp_jni.h"

#include <freerdp/log.h>
#define TAG CLIENT_TAG("android.callback")

typedef struct
{
	const char* name;
	const char* signature;
	jmethodID method;
} android_jni_callback_entry;

static JavaVM* jVM = nullptr;
static jclass jLibFreeRDPClass = nullptr;

static android_jni_callback_entry gCallbacks[ANDROID_CB_COUNT] = {
	[ANDROID_CB_ON_GRAPHICS_UPDATE] = { "OnGraphicsUpdate", "(JIIII)V", nullptr },
	[ANDROID_CB_ON_GRAPHICS_RESIZE] = { "OnGraphicsResize", "(JIII)V", nullptr },
	[ANDROID_CB_ON_SETTINGS_CHANGED] = { "OnSettingsChanged", "(JIII)V", nullptr },
	[ANDROID_CB_ON_PRE_CONNECT] = { "OnPreConnect", "(J)V", nullptr },
	[ANDROID_CB_ON_CONNECTION_SUCCESS] = { "OnConnectionSuccess", "(J)V", nullptr },
	[ANDROID_CB_ON_CONNECTION_FAILURE] = { "OnConnectionFailure", "(J)V", nullptr },
	[ANDROID_CB_ON_DISCONNECTING] = { "OnDisconnecting", "(J)V", nullptr },
	[ANDROID_CB_ON_DISCONNECTED] = { "OnDisconnected", "(J)V", nullptr },
	[ANDROID_CB_ON_POINTER_SET] = { "OnPointerSet", "(J[IIIII)V", nullptr },
	[ANDROID_CB_ON_POINTER_SET_NULL] = { "OnPointerSetNull", "(J)V", nullptr },
	[ANDROID_CB_ON_POINTER_SET_DEFAULT] = { "OnPointerSetDefault", "(J)V", nullptr },
	[ANDROID_CB_ON_REMOTE_CLIPBOARD_CHANGED] = { "OnRemoteClipboardChanged",
	                                             "(JLjava/lang/String;)V", nullptr },
	[ANDROID_CB_ON_AUTHENTICATE] = { "OnAuthenticate",
	                                 "(JLjava/lang/StringBuilder;Ljava/lang/StringBuilder;"
	                                 "Ljava/lang/StringBuilder;)Z",
	                                 nullptr },
	[ANDROID_CB_ON_GATEWAY_AUTHENTICATE] = { "OnGatewayAuthenticate",
	                                         "(JLjava/lang/StringBuilder;Ljava/lang/StringBuilder;"
	                                         "Ljava/lang/StringBuilder;)Z",
	                                         nullptr },
	[ANDROID_CB_ON_VERIFY_CERTIFICATE_EX] = { "OnVerifyCertificateEx",
	                                          "(JLjava/lang/String;JLjava/lang/String;"
	                                          "Ljava/lang/String;Ljava/lang/String;"
	                                          "Ljava/lang/String;J)I",
	                                          nullptr },
	[ANDROID_CB_ON_VERIFY_CHANGED_CERTIFICATE_EX] = { "OnVerifyChangedCertificateEx",
	                                                  "(JLjava/lang/String;JLjava/lang/String;"
	                                                  "Ljava/lang/String;Ljava/lang/String;"
	                                                  "Ljava/lang/String;Ljava/lang/String;"
	                                                  "Ljava/lang/String;Ljava/lang/String;J)I",
	                                                  nullptr },
};

jint init_callback_environment(JavaVM* vm, JNIEnv* env, jclass libFreeRDPClass)
{
	if (!vm || !env || !libFreeRDPClass)
		return JNI_ERR;

	jclass globalClass = (jclass)(*env)->NewGlobalRef(env, libFreeRDPClass);
	if (!globalClass)
	{
		if ((*env)->ExceptionCheck(env))
			(*env)->ExceptionClear(env);
		WLog_ERR(TAG, "init_callback_environment: failed to create global ref for %s",
		         JAVA_LIBFREERDP_CLASS);
		return JNI_ERR;
	}

	jVM = vm;
	jLibFreeRDPClass = globalClass;

	for (size_t i = 0; i < ANDROID_CB_COUNT; i++)
	{
		gCallbacks[i].method = (*env)->GetStaticMethodID(env, jLibFreeRDPClass, gCallbacks[i].name,
		                                                 gCallbacks[i].signature);
		if (!gCallbacks[i].method)
		{
			if ((*env)->ExceptionCheck(env))
				(*env)->ExceptionClear(env);
			WLog_WARN(TAG, "optional callback %s %s not found during JNI_OnLoad",
			          gCallbacks[i].name, gCallbacks[i].signature);
		}
	}

	return JNI_VERSION_1_6;
}

void uninit_callback_environment(JNIEnv* env)
{
	for (size_t i = 0; i < ANDROID_CB_COUNT; i++)
		gCallbacks[i].method = nullptr;

	if (env && jLibFreeRDPClass)
		(*env)->DeleteGlobalRef(env, jLibFreeRDPClass);
	jLibFreeRDPClass = nullptr;
	jVM = nullptr;
}

jmethodID freerdp_callback_get_method(android_jni_callback_id id)
{
	if ((size_t)id >= ANDROID_CB_COUNT)
		return nullptr;
	return gCallbacks[id].method;
}

/* attach current thread to jvm; fast-path GetEnv when already attached */
jboolean jni_attach_thread(JNIEnv** env)
{
	if (!env)
		return JNI_FALSE;
	*env = nullptr;
	if (!jVM)
		return JNI_FALSE;

	const jint getEnvStatus = (*jVM)->GetEnv(jVM, (void**)env, JNI_VERSION_1_6);
	if (getEnvStatus == JNI_OK)
		return JNI_FALSE;
	if (getEnvStatus != JNI_EDETACHED)
	{
		WLog_ERR(TAG, "android_java_callback: GetEnv failed with %d", getEnvStatus);
		*env = nullptr;
		return JNI_FALSE;
	}

	WLog_DBG(TAG, "android_java_callback: attaching current thread");
	if ((*jVM)->AttachCurrentThread(jVM, env, nullptr) != JNI_OK || !*env)
	{
		WLog_ERR(TAG, "android_java_callback: failed to attach current thread");
		*env = nullptr;
		return JNI_FALSE;
	}
	return JNI_TRUE;
}

/* detach current thread from JVM */
void jni_detach_thread(void)
{
	if (jVM)
		(*jVM)->DetachCurrentThread(jVM);
}

static void jni_clear_callback_exception(JNIEnv* env, const char* callback)
{
	if (env && (*env)->ExceptionCheck(env))
	{
		WLog_ERR(TAG, "Java exception in callback %s; clearing it to keep the native worker valid",
		         callback ? callback : "<unknown>");
		(*env)->ExceptionClear(env);
	}
}

static jmethodID java_callback_resolve_method(JNIEnv* env, const char* callback,
                                              const char* signature)
{
	if (!env || !jLibFreeRDPClass || !callback || !signature)
		return nullptr;

	for (size_t i = 0; i < ANDROID_CB_COUNT; i++)
	{
		if (strcmp(gCallbacks[i].name, callback) == 0 &&
		    strcmp(gCallbacks[i].signature, signature) == 0)
			return gCallbacks[i].method;
	}

	return (*env)->GetStaticMethodID(env, jLibFreeRDPClass, callback, signature);
}

/* callback with void result using pre-cached jmethodID */
static void java_callback_void_method(jmethodID jCallback, const char* callback, va_list args)
{
	JNIEnv* env = nullptr;
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass || !jCallback)
		goto finish;

	(*env)->CallStaticVoidMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();
}

/* callback with bool result using pre-cached jmethodID */
static jboolean java_callback_bool_method(jmethodID jCallback, const char* callback, va_list args)
{
	jboolean res = JNI_FALSE;
	JNIEnv* env = nullptr;
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass || !jCallback)
		goto finish;

	res = (*env)->CallStaticBooleanMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

/* callback with int result using pre-cached jmethodID */
static jint java_callback_int_method(jmethodID jCallback, const char* callback, va_list args)
{
	jint res = 0;
	JNIEnv* env = nullptr;
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass || !jCallback)
		goto finish;

	res = (*env)->CallStaticIntMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

/* callback with void result (name/signature fallback) */
static void java_callback_void(const char* callback, const char* signature, va_list args)
{
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass)
		goto finish;

	jmethodID jCallback = java_callback_resolve_method(env, callback, signature);
	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id for %s", callback);
		goto finish;
	}

	(*env)->CallStaticVoidMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();
}

/* callback with bool result (name/signature fallback) */
static jboolean java_callback_bool(const char* callback, const char* signature, va_list args)
{
	jboolean res = JNI_FALSE;
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass)
		goto finish;

	jmethodID jCallback = java_callback_resolve_method(env, callback, signature);
	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id for %s", callback);
		goto finish;
	}

	res = (*env)->CallStaticBooleanMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

/* callback with int result (name/signature fallback) */
static jint java_callback_int(const char* callback, const char* signature, va_list args)
{
	jint res = 0;
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !jLibFreeRDPClass)
		goto finish;

	jmethodID jCallback = java_callback_resolve_method(env, callback, signature);
	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id for %s", callback);
		goto finish;
	}

	res = (*env)->CallStaticIntMethodV(env, jLibFreeRDPClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

void freerdp_callback_id(android_jni_callback_id id, ...)
{
	if ((size_t)id >= ANDROID_CB_COUNT)
		return;
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, id);
	java_callback_void_method(gCallbacks[id].method, gCallbacks[id].name, vl);
	va_end(vl);
}

jboolean freerdp_callback_bool_id(android_jni_callback_id id, ...)
{
	if ((size_t)id >= ANDROID_CB_COUNT)
		return JNI_FALSE;
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, id);
	jboolean res = java_callback_bool_method(gCallbacks[id].method, gCallbacks[id].name, vl);
	va_end(vl);
	return res;
}

jint freerdp_callback_int_id(android_jni_callback_id id, ...)
{
	if ((size_t)id >= ANDROID_CB_COUNT)
		return 0;
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, id);
	jint res = java_callback_int_method(gCallbacks[id].method, gCallbacks[id].name, vl);
	va_end(vl);
	return res;
}

/* callback to freerdp class */
void freerdp_callback(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	java_callback_void(callback, signature, vl);
	va_end(vl);
}

jboolean freerdp_callback_bool_result(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	jboolean res = java_callback_bool(callback, signature, vl);
	va_end(vl);
	return res;
}

jint freerdp_callback_int_result(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	jint res = java_callback_int(callback, signature, vl);
	va_end(vl);
	return res;
}
