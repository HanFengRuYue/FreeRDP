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

#include "android_jni_callback.h"
#include "android_freerdp_jni.h"

#include <freerdp/log.h>
#define TAG CLIENT_TAG("android.callback")

static JavaVM* jVM;
static jobject jLibFreeRDPObject;

static const char* jLibFreeRDPPath = JAVA_LIBFREERDP_CLASS;

static BOOL jni_load_class(JNIEnv* env, const char* path, jobject* objptr)
{
	jclass class = nullptr;
	jmethodID method = nullptr;
	jobject object = nullptr;
	BOOL rc = FALSE;

	if (!env || !path || !objptr)
		return FALSE;
	*objptr = nullptr;

	WLog_DBG(TAG, "jni_load_class: %s", path);
	class = (*env)->FindClass(env, path);

	if (!class)
	{
		WLog_ERR(TAG, "jni_load_class: failed to find class %s", path);
		goto finish;
	}

	method = (*env)->GetMethodID(env, class, "<init>", "()V");

	if (!method)
	{
		WLog_ERR(TAG, "jni_load_class: failed to find class constructor of %s", path);
		goto finish;
	}

	object = (*env)->NewObject(env, class, method);

	if (!object)
	{
		WLog_ERR(TAG, "jni_load_class: failed create new object of %s", path);
		goto finish;
	}

	(*objptr) = (*env)->NewGlobalRef(env, object);
	rc = *objptr != nullptr;
finish:
	if ((*env)->ExceptionCheck(env))
	{
		WLog_ERR(TAG, "jni_load_class: Java exception while loading %s", path);
		(*env)->ExceptionClear(env);
	}
	if (object)
		(*env)->DeleteLocalRef(env, object);
	if (class)
		(*env)->DeleteLocalRef(env, class);
	return rc;
}

jint init_callback_environment(JavaVM* vm, JNIEnv* env)
{
	if (!vm || !env)
		return JNI_ERR;
	jVM = vm;
	return jni_load_class(env, jLibFreeRDPPath, &jLibFreeRDPObject) ? JNI_VERSION_1_6 : JNI_ERR;
}

void uninit_callback_environment(JNIEnv* env)
{
	if (env && jLibFreeRDPObject)
		(*env)->DeleteGlobalRef(env, jLibFreeRDPObject);
	jLibFreeRDPObject = nullptr;
	jVM = nullptr;
}

/* attach current thread to jvm */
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

/* attach current thread to JVM */
void jni_detach_thread()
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

/* callback with void result */
static void java_callback_void(jobject obj, const char* callback, const char* signature,
                               va_list args)
{
	jclass jObjClass = nullptr;
	jmethodID jCallback = nullptr;
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !obj)
		goto finish;
	jObjClass = (*env)->GetObjectClass(env, obj);

	if (!jObjClass)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get class reference");
		goto finish;
	}

	jCallback = (*env)->GetStaticMethodID(env, jObjClass, callback, signature);

	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id");
		goto finish;
	}

	(*env)->CallStaticVoidMethodV(env, jObjClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (env && jObjClass)
		(*env)->DeleteLocalRef(env, jObjClass);
	if (attached == JNI_TRUE)
		jni_detach_thread();
}

/* callback with bool result */
static jboolean java_callback_bool(jobject obj, const char* callback, const char* signature,
                                   va_list args)
{
	jclass jObjClass = nullptr;
	jmethodID jCallback = nullptr;
	jboolean res = JNI_FALSE;
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !obj)
		goto finish;
	jObjClass = (*env)->GetObjectClass(env, obj);

	if (!jObjClass)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get class reference");
		goto finish;
	}

	jCallback = (*env)->GetStaticMethodID(env, jObjClass, callback, signature);

	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id");
		goto finish;
	}

	res = (*env)->CallStaticBooleanMethodV(env, jObjClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (env && jObjClass)
		(*env)->DeleteLocalRef(env, jObjClass);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

/* callback with int result */
static jint java_callback_int(jobject obj, const char* callback, const char* signature,
                              va_list args)
{
	jclass jObjClass = nullptr;
	jmethodID jCallback = nullptr;
	jint res = 0;
	JNIEnv* env = nullptr;
	WLog_DBG(TAG, "java_callback: %s (%s)", callback, signature);
	const jboolean attached = jni_attach_thread(&env);
	if (!env || !obj)
		goto finish;
	jObjClass = (*env)->GetObjectClass(env, obj);

	if (!jObjClass)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get class reference");
		goto finish;
	}

	jCallback = (*env)->GetStaticMethodID(env, jObjClass, callback, signature);

	if (!jCallback)
	{
		WLog_ERR(TAG, "android_java_callback: failed to get method id");
		goto finish;
	}

	res = (*env)->CallStaticIntMethodV(env, jObjClass, jCallback, args);
finish:
	jni_clear_callback_exception(env, callback);
	if (env && jObjClass)
		(*env)->DeleteLocalRef(env, jObjClass);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

/* callback to freerdp class */
void freerdp_callback(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	java_callback_void(jLibFreeRDPObject, callback, signature, vl);
	va_end(vl);
}

jboolean freerdp_callback_bool_result(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	jboolean res = java_callback_bool(jLibFreeRDPObject, callback, signature, vl);
	va_end(vl);
	return res;
}

jint freerdp_callback_int_result(const char* callback, const char* signature, ...)
{
	va_list vl = WINPR_C_ARRAY_INIT;
	va_start(vl, signature);
	jint res = java_callback_int(jLibFreeRDPObject, callback, signature, vl);
	va_end(vl);
	return res;
}
