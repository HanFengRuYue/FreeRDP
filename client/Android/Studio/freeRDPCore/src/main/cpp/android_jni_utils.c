/**
 * FreeRDP: A Remote Desktop Protocol Implementation
 * Android Event System
 *
 * Copyright 2013 Felix Long
 * Copyright 2013 Thincast Technologies GmbH, Author: Martin Fleisz
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

#include "android_jni_utils.h"

#include <locale.h>
#include <freerdp/channels/channels.h>
#include <freerdp/log.h>
#include <winpr/string.h>

#include "android_jni_callback.h"

#define TAG CLIENT_TAG("android.utils")

JavaVM* g_JavaVm;

JavaVM* getJavaVM()
{
	return g_JavaVm;
}

JNIEnv* getJNIEnv()
{
	JNIEnv* env = nullptr;
	if (!g_JavaVm)
	{
		WLog_ERR(TAG, "JavaVM is not initialized");
		return nullptr;
	}
	if ((*g_JavaVm)->GetEnv(g_JavaVm, (void**)&env, JNI_VERSION_1_4) != JNI_OK)
	{
		WLog_FATAL(TAG, "Failed to obtain JNIEnv");
		return nullptr;
	}
	return env;
}

jobject create_string_builder(JNIEnv* env, char* initialStr)
{
	jclass cls = nullptr;
	jmethodID methodId = nullptr;
	jobject obj = nullptr;
	jstring jstr = nullptr;

	if (!env)
		return nullptr;

	// get class
	cls = (*env)->FindClass(env, "java/lang/StringBuilder");
	if (!cls)
		goto fail;

	if (initialStr)
	{
		// get method id for constructor
		methodId = (*env)->GetMethodID(env, cls, "<init>", "(Ljava/lang/String;)V");
		if (!methodId)
			goto fail;

		// FreeRDP strings are standard UTF-8. NewStringUTF consumes JNI modified UTF-8 and
		// corrupts supplementary characters, so convert explicitly.
		jstr = jniNewStringUTF(env, initialStr, -1);
		if (!jstr)
			goto fail;

		// construct new StringBuilder
		obj = (*env)->NewObject(env, cls, methodId, jstr);
	}
	else
	{
		// get method id for constructor
		methodId = (*env)->GetMethodID(env, cls, "<init>", "()V");
		if (!methodId)
			goto fail;

		// construct new StringBuilder
		obj = (*env)->NewObject(env, cls, methodId);
	}

fail:
	if (jstr)
		(*env)->DeleteLocalRef(env, jstr);
	if (cls)
		(*env)->DeleteLocalRef(env, cls);
	return obj;
}

char* get_string_from_string_builder(JNIEnv* env, jobject strBuilder)
{
	jclass cls = nullptr;
	jmethodID methodId = nullptr;
	jstring strObj = nullptr;
	char* result = nullptr;

	if (!env || !strBuilder)
		return nullptr;

	// get class
	cls = (*env)->FindClass(env, "java/lang/StringBuilder");
	if (!cls)
		goto fail;

	// get method id for constructor
	methodId = (*env)->GetMethodID(env, cls, "toString", "()Ljava/lang/String;");
	if (!methodId)
		goto fail;

	// get jstring representation of our buffer
	strObj = (*env)->CallObjectMethod(env, strBuilder, methodId);
	if (!strObj || (*env)->ExceptionCheck(env))
		goto fail;

	result = jniStringToUtf8(env, strObj, nullptr);

fail:
	if (strObj)
		(*env)->DeleteLocalRef(env, strObj);
	if (cls)
		(*env)->DeleteLocalRef(env, cls);
	return result;
}

static jchar* jniCopyStringChars(JNIEnv* env, jstring input, jsize* length)
{
	if (!env || !input || !length)
		return nullptr;

	*length = (*env)->GetStringLength(env, input);
	if (*length < 0)
		return nullptr;

	const jchar* chars = (*env)->GetStringChars(env, input, nullptr);
	if (!chars)
		return nullptr;

	jchar* copy = (jchar*)calloc((size_t)*length + 1ull, sizeof(jchar));
	if (copy)
	{
		for (jsize x = 0; x < *length; x++)
		{
			/* Embedded NUL cannot be represented by the NUL-terminated WinPR conversion API.
			 * Reject instead of silently truncating a credential, command-line argument or
			 * clipboard payload. */
			if (chars[x] == 0)
			{
				free(copy);
				copy = nullptr;
				break;
			}
			copy[x] = chars[x];
		}
	}

	(*env)->ReleaseStringChars(env, input, chars);
	return copy;
}

char* jniStringToUtf8(JNIEnv* env, jstring input, size_t* length)
{
	jsize utf16Length = 0;
	jchar* utf16 = jniCopyStringChars(env, input, &utf16Length);
	if (!utf16)
		return nullptr;

	size_t utf8Length = 0;
	char* result = ConvertWCharToUtf8Alloc((const WCHAR*)utf16, &utf8Length);
	free(utf16);
	if (length)
		*length = result ? utf8Length : 0;
	return result;
}

jstring jniNewStringUTF(JNIEnv* env, const char* in, int len)
{
	if (!env || !in)
		return nullptr;

	if (len < 0)
	{
		const size_t inputLength = strlen(in);
		if (inputLength > INT32_MAX)
			return nullptr;
		len = (int)inputLength;
	}
	else if (memchr(in, '\0', (size_t)len) != nullptr)
	{
		/* The conversion API is NUL-terminated. Reject embedded NUL instead of returning
		 * a silently truncated Java string. */
		return nullptr;
	}

	char* terminated = (char*)calloc((size_t)len + 1ull, sizeof(char));
	if (!terminated)
		return nullptr;
	memcpy(terminated, in, (size_t)len);

	size_t utf16Length = 0;
	WCHAR* utf16 = ConvertUtf8ToWCharAlloc(terminated, &utf16Length);
	free(terminated);
	if (!utf16 || utf16Length > INT32_MAX)
	{
		free(utf16);
		return nullptr;
	}

	jstring out = (*env)->NewString(env, (const jchar*)utf16, (jsize)utf16Length);
	free(utf16);
	return out;
}
