/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Android JNI Callback Helpers
 *
 * Copyright 2010-2012 Marc-Andre Moreau <marcandre.moreau@gmail.com>
 * Copyright 2011-2013 Thincast Technologies GmbH, Author: Martin Fleisz
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#ifndef FREERDP_CLIENT_ANDROID_JNI_CALLBACK_H
#define FREERDP_CLIENT_ANDROID_JNI_CALLBACK_H

#include <jni.h>
#include <stdarg.h>
#include <freerdp/api.h>

typedef enum
{
	ANDROID_CB_ON_GRAPHICS_UPDATE = 0,
	ANDROID_CB_ON_GRAPHICS_RESIZE,
	ANDROID_CB_ON_SETTINGS_CHANGED,
	ANDROID_CB_ON_PRE_CONNECT,
	ANDROID_CB_ON_CONNECTION_SUCCESS,
	ANDROID_CB_ON_CONNECTION_FAILURE,
	ANDROID_CB_ON_DISCONNECTING,
	ANDROID_CB_ON_DISCONNECTED,
	ANDROID_CB_ON_POINTER_SET,
	ANDROID_CB_ON_POINTER_SET_NULL,
	ANDROID_CB_ON_POINTER_SET_DEFAULT,
	ANDROID_CB_ON_REMOTE_CLIPBOARD_CHANGED,
	ANDROID_CB_ON_AUTHENTICATE,
	ANDROID_CB_ON_GATEWAY_AUTHENTICATE,
	ANDROID_CB_ON_VERIFY_CERTIFICATE_EX,
	ANDROID_CB_ON_VERIFY_CHANGED_CERTIFICATE_EX,
	ANDROID_CB_COUNT
} android_jni_callback_id;

FREERDP_LOCAL jint init_callback_environment(JavaVM* vm, JNIEnv* env, jclass libFreeRDPClass);
FREERDP_LOCAL void uninit_callback_environment(JNIEnv* env);
FREERDP_LOCAL jmethodID freerdp_callback_get_method(android_jni_callback_id id);
FREERDP_LOCAL jboolean jni_attach_thread(JNIEnv** env);
FREERDP_LOCAL void jni_detach_thread(void);
FREERDP_LOCAL void freerdp_callback_id(android_jni_callback_id id, ...);
FREERDP_LOCAL jboolean freerdp_callback_bool_id(android_jni_callback_id id, ...);
FREERDP_LOCAL jint freerdp_callback_int_id(android_jni_callback_id id, ...);
FREERDP_LOCAL void freerdp_callback(const char* callback, const char* signature, ...);
FREERDP_LOCAL jboolean freerdp_callback_bool_result(const char* callback, const char* signature,
                                                    ...);
FREERDP_LOCAL jint freerdp_callback_int_result(const char* callback, const char* signature, ...);

#endif /* FREERDP_CLIENT_ANDROID_JNI_CALLBACK_H */
