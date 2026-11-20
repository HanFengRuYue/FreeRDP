/*
   Android JNI Client Layer

   Copyright 2010-2012 Marc-Andre Moreau <marcandre.moreau@gmail.com>
   Copyright 2013 Thincast Technologies GmbH, Author: Martin Fleisz
   Copyright 2013 Thincast Technologies GmbH, Author: Armin Novak
   Copyright 2015 Bernhard Miklautz <bernhard.miklautz@thincast.com>
   Copyright 2016 Thincast Technologies GmbH
   Copyright 2016 Armin Novak <armin.novak@thincast.com>

   This Source Code Form is subject to the terms of the Mozilla Public License, v. 2.0.
   If a copy of the MPL was not distributed with this file, You can obtain one at
   http://mozilla.org/MPL/2.0/.
*/

#include <freerdp/config.h>

#include <locale.h>

#include <jni.h>
#include <stdio.h>
#include <stdlib.h>
#include <errno.h>
#include <pthread.h>

#include <winpr/assert.h>
#include <winpr/image.h>
#include <winpr/string.h>

#include <freerdp/freerdp.h>
#include <freerdp/crypto/certificate.h>
#include <freerdp/graphics.h>
#include <freerdp/codec/rfx.h>
#include <freerdp/gdi/gdi.h>
#include <freerdp/gdi/gfx.h>
#include <freerdp/client/rdpei.h>
#include <freerdp/client/rdpgfx.h>
#include <freerdp/client/cliprdr.h>
#include <freerdp/codec/h264.h>
#include <freerdp/codec/video.h>
#include <freerdp/channels/channels.h>
#include <freerdp/client/channels.h>
#include <freerdp/client/cmdline.h>
#include <freerdp/client.h>
#include <freerdp/constants.h>
#include <freerdp/locale/keyboard.h>
#include <freerdp/primitives.h>
#include <freerdp/version.h>
#include <freerdp/settings.h>
#include <freerdp/utils/signal.h>

#include <android/bitmap.h>

#include "android_jni_callback.h"
#include "android_jni_utils.h"
#include "android_cliprdr.h"
#include "android_disp.h"
#include "android_rail.h"
#include "android_freerdp_jni.h"

#if defined(WITH_GPROF)
#include "jni/prof.h"
#endif

#define TAG CLIENT_TAG("android")
#define ANDROID_FRAMEBUFFER_MAX_DIMENSION 8192u
#define ANDROID_FRAMEBUFFER_MAX_PIXELS 16777216ull
#define ANDROID_CURSOR_MAX_DIMENSION 512u
#define ANDROID_CLIPBOARD_MAX_UTF16_CHARS (256u * 1024u)
#define ANDROID_CLIPBOARD_MAX_UTF8_BYTES (1024u * 1024u)
#define ANDROID_X509_MAX_PEM_BYTES (1024u * 1024u)
#define ANDROID_COMMAND_LINE_MAX_ARGS 512
#define ANDROID_COMMAND_LINE_MAX_UTF16_CHARS (16u * 1024u)
#define ANDROID_COMMAND_LINE_MAX_UTF8_BYTES (1024u * 1024u)
#define ANDROID_NATIVE_SHUTDOWN_WAIT_MS 15000u

/* Defines the JNI version supported by this library. */
#define FREERDP_JNI_VERSION FREERDP_VERSION_FULL

#define ANDROID_RECONNECT_MAX_DELAY_MS 3000

/*
 * The Android shim can be rebuilt before the ExternalProject install tree has
 * refreshed freerdp.h.  Keep this declaration local so incremental native
 * builds can consume the matching core symbol in the same build.
 */
FREERDP_API BOOL freerdp_get_transport_snapshot(const rdpRdp* rdp, INT64* values, size_t count);

static jclass gJavaActivityClass;
static jmethodID gOnPointerSetMethod;
static jmethodID gOnRailWindowUpdateMethod;

static UINT android_UpdateWindowFromSurface(RdpgfxClientContext* context, gdiGfxSurface* surface);

static void android_OnChannelConnectedEventHandler(void* context,
                                                   const ChannelConnectedEventArgs* e)
{
	androidContext* afc;

	if (!context || !e)
	{
		WLog_FATAL(TAG, "(context=%p, EventArgs=%p", context, (void*)e);
		return;
	}

	afc = (androidContext*)context;

	if (strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME) == 0)
	{
		if (!android_cliprdr_init(afc, (CliprdrClientContext*)e->pInterface))
			WLog_ERR(TAG, "failed to initialize cliprdr channel");
	}
	else if (strcmp(e->name, DISP_DVC_CHANNEL_NAME) == 0)
	{
		if (!android_disp_init(afc, (DispClientContext*)e->pInterface))
			WLog_ERR(TAG, "failed to initialize display-control channel");
	}
	else if (strcmp(e->name, RAIL_SVC_CHANNEL_NAME) == 0)
	{
		if (!android_rail_init(afc, (RailClientContext*)e->pInterface))
			WLog_ERR(TAG, "failed to initialize rail channel");
	}
	else if (strcmp(e->name, RDPEI_DVC_CHANNEL_NAME) == 0)
	{
		/* Native multi-touch: stash the rdpei client context so freerdp_send_touch can drive
		 * TouchBegin/Update/End. The plugin self-initialises; we only need the handle. */
		afc->rdpei = (RdpeiClientContext*)e->pInterface;
		WLog_DBG(TAG, "rdpei channel connected");
	}
	else if (strcmp(e->name, RDPGFX_DVC_CHANNEL_NAME) == 0)
	{
		freerdp_client_OnChannelConnectedEventHandler(context, e);
		RdpgfxClientContext* gfx = (RdpgfxClientContext*)e->pInterface;
		if (gfx)
			gfx->UpdateWindowFromSurface = android_UpdateWindowFromSurface;
	}
	else
		freerdp_client_OnChannelConnectedEventHandler(context, e);
}

static void android_OnChannelDisconnectedEventHandler(void* context,
                                                      const ChannelDisconnectedEventArgs* e)
{
	androidContext* afc;

	if (!context || !e)
	{
		WLog_FATAL(TAG, "(context=%p, EventArgs=%p", context, (void*)e);
		return;
	}

	afc = (androidContext*)context;

	if (strcmp(e->name, CLIPRDR_SVC_CHANNEL_NAME) == 0)
	{
		android_cliprdr_uninit(afc, (CliprdrClientContext*)e->pInterface);
	}
	else if (strcmp(e->name, DISP_DVC_CHANNEL_NAME) == 0)
	{
		android_disp_uninit(afc, (DispClientContext*)e->pInterface);
	}
	else if (strcmp(e->name, RAIL_SVC_CHANNEL_NAME) == 0)
	{
		android_rail_uninit(afc, (RailClientContext*)e->pInterface);
	}
	else if (strcmp(e->name, RDPEI_DVC_CHANNEL_NAME) == 0)
	{
		afc->rdpei = nullptr;
		WLog_DBG(TAG, "rdpei channel disconnected");
	}
	else
		freerdp_client_OnChannelDisconnectedEventHandler(context, e);
}

static BOOL android_begin_paint(rdpContext* context)
{
	return TRUE;
}

static BOOL android_end_paint(rdpContext* context)
{
	HGDI_WND hwnd;
	int ninvalid;
	rdpGdi* gdi;
	HGDI_RGN cinvalid;
	int x1, y1, x2, y2;
	androidContext* ctx = (androidContext*)context;
	rdpSettings* settings;

	if (!ctx || !context->instance)
		return FALSE;

	settings = context->settings;

	if (!settings)
		return FALSE;

	gdi = context->gdi;

	if (!gdi || !gdi->primary || !gdi->primary->hdc)
		return FALSE;

	hwnd = ctx->common.context.gdi->primary->hdc->hwnd;

	if (!hwnd)
		return FALSE;

	ninvalid = hwnd->ninvalid;

	if (ninvalid < 1)
		return TRUE;

	cinvalid = hwnd->cinvalid;

	if (!cinvalid)
		return FALSE;

	x1 = cinvalid[0].x;
	y1 = cinvalid[0].y;
	x2 = cinvalid[0].x + cinvalid[0].w;
	y2 = cinvalid[0].y + cinvalid[0].h;

	for (int i = 0; i < ninvalid; i++)
	{
		x1 = MIN(x1, cinvalid[i].x);
		y1 = MIN(y1, cinvalid[i].y);
		x2 = MAX(x2, cinvalid[i].x + cinvalid[i].w);
		y2 = MAX(y2, cinvalid[i].y + cinvalid[i].h);
	}

	freerdp_callback("OnGraphicsUpdate", "(JIIII)V", (jlong)context->instance, x1, y1, x2 - x1,
	                 y2 - y1);

	hwnd->invalid->null = TRUE;
	hwnd->ninvalid = 0;
	return TRUE;
}

static BOOL android_framebuffer_dimensions_safe(UINT32 width, UINT32 height)
{
	return width > 0 && height > 0 && width <= ANDROID_FRAMEBUFFER_MAX_DIMENSION &&
	       height <= ANDROID_FRAMEBUFFER_MAX_DIMENSION &&
	       (UINT64)width * (UINT64)height <= ANDROID_FRAMEBUFFER_MAX_PIXELS;
}

static BOOL android_desktop_resize(rdpContext* context)
{
	WINPR_ASSERT(context);
	WINPR_ASSERT(context->settings);
	WINPR_ASSERT(context->instance);

	const UINT32 width = freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopWidth);
	const UINT32 height = freerdp_settings_get_uint32(context->settings, FreeRDP_DesktopHeight);

	if (!android_framebuffer_dimensions_safe(width, height))
	{
		WLog_ERR(TAG, "rejecting unsafe framebuffer dimensions %" PRIu32 "x%" PRIu32, width,
		         height);
		freerdp_set_last_error_log(context, FREERDP_ERROR_CONNECT_FAILED);
		return FALSE;
	}

	if (context->gdi && !gdi_resize(context->gdi, width, height))
		return FALSE;

	freerdp_callback("OnGraphicsResize", "(JIII)V", (jlong)context->instance, width, height,
	                 freerdp_settings_get_uint32(context->settings, FreeRDP_ColorDepth));
	return TRUE;
}

static BOOL android_pre_connect(freerdp* instance)
{
	WINPR_ASSERT(instance);
	WINPR_ASSERT(instance->context);

	rdpSettings* settings = instance->context->settings;

	if (!settings)
		return FALSE;

	((androidContext*)instance->context)->multitransportRequested =
	    freerdp_settings_get_bool(settings, FreeRDP_SupportMultitransport);

	/* Always route the full X.509 chain through PocketRDP's pin/TOFU callback. The legacy
	 * VerifyCertificateEx callback only runs for certificates that fail CA validation, which lets
	 * a CA-valid replacement bypass an existing application pin. */
	if (!freerdp_settings_set_bool(settings, FreeRDP_IgnoreCertificate, FALSE) ||
	    !freerdp_settings_set_bool(settings, FreeRDP_ExternalCertificateManagement, TRUE))
	{
		WLog_ERR(TAG, "failed to enable external certificate verification");
		return FALSE;
	}

	int rc = PubSub_SubscribeChannelConnected(instance->context->pubSub,
	                                          android_OnChannelConnectedEventHandler);

	if (rc != CHANNEL_RC_OK)
	{
		WLog_ERR(TAG, "Could not subscribe to connect event handler [%08X]", rc);
		return FALSE;
	}

	rc = PubSub_SubscribeChannelDisconnected(instance->context->pubSub,
	                                         android_OnChannelDisconnectedEventHandler);

	if (rc != CHANNEL_RC_OK)
	{
		WLog_ERR(TAG, "Could not subscribe to disconnect event handler [%08X]", rc);
		return FALSE;
	}

	freerdp_callback("OnPreConnect", "(J)V", (jlong)instance);
	return TRUE;
}

typedef struct
{
	rdpPointer pointer;
	size_t size;
	void* data;
} androidPointer;

static BOOL android_Pointer_New(rdpContext* context, rdpPointer* pointer)
{
	WINPR_ASSERT(context);
	WINPR_ASSERT(pointer);
	WINPR_ASSERT(context->gdi);

	androidPointer* ptr = (androidPointer*)pointer;
	if (!ptr)
		return FALSE;

	if (pointer->width == 0 || pointer->height == 0 ||
	    pointer->width > ANDROID_CURSOR_MAX_DIMENSION ||
	    pointer->height > ANDROID_CURSOR_MAX_DIMENSION)
	{
		WLog_WARN(TAG, "rejecting unsafe cursor dimensions %" PRIu32 "x%" PRIu32,
		          pointer->width, pointer->height);
		return FALSE;
	}

	ptr->size = 4ull * pointer->width * pointer->height;
	ptr->data = winpr_aligned_malloc(ptr->size, 16);
	if (!ptr->data)
		return FALSE;

	if (!freerdp_image_copy_from_pointer_data(
	        ptr->data, PIXEL_FORMAT_BGRA32, 0, 0, 0, pointer->width, pointer->height,
	        pointer->xorMaskData, pointer->lengthXorMask, pointer->andMaskData,
	        pointer->lengthAndMask, pointer->xorBpp, &context->gdi->palette))
	{
		winpr_aligned_free(ptr->data);
		ptr->data = nullptr;
		return FALSE;
	}

	return TRUE;
}

static void android_Pointer_Free(rdpContext* context, rdpPointer* pointer)
{
	WINPR_UNUSED(context);
	androidPointer* ptr = (androidPointer*)pointer;

	if (ptr)
	{
		winpr_aligned_free(ptr->data);
		ptr->data = nullptr;
	}
}

static BOOL android_Pointer_Set(rdpContext* context, rdpPointer* pointer)
{
	WINPR_ASSERT(context);
	WINPR_ASSERT(pointer);

	androidPointer* ptr = (androidPointer*)pointer;
	if (!ptr->data)
		return FALSE;

	const jsize nPixels = (jsize)(pointer->width * pointer->height);

	JNIEnv* env = nullptr;
	jboolean attached = jni_attach_thread(&env);

	if (!env || !gJavaActivityClass || !gOnPointerSetMethod)
		goto done;

	jintArray pixels = (*env)->NewIntArray(env, nPixels);
	if (!pixels)
		goto done;

	(*env)->SetIntArrayRegion(env, pixels, 0, nPixels, (const jint*)ptr->data);
	(*env)->CallStaticVoidMethod(env, gJavaActivityClass, gOnPointerSetMethod,
	                             (jlong)context->instance, pixels, (jint)pointer->width,
	                             (jint)pointer->height, (jint)pointer->xPos, (jint)pointer->yPos);
	(*env)->DeleteLocalRef(env, pixels);
	if ((*env)->ExceptionCheck(env))
	{
		WLog_ERR(TAG, "Java exception in OnPointerSet");
		(*env)->ExceptionClear(env);
	}
done:
	if (attached)
		jni_detach_thread();

	return TRUE;
}

static BOOL android_Pointer_SetPosition(rdpContext* context, UINT32 x, UINT32 y)
{
	WINPR_ASSERT(context);

	return TRUE;
}

static BOOL android_Pointer_SetNull(rdpContext* context)
{
	WINPR_ASSERT(context);

	freerdp_callback("OnPointerSetNull", "(J)V", (jlong)context->instance);
	return TRUE;
}

static BOOL android_Pointer_SetDefault(rdpContext* context)
{
	WINPR_ASSERT(context);

	freerdp_callback("OnPointerSetDefault", "(J)V", (jlong)context->instance);
	return TRUE;
}

static UINT android_UpdateWindowFromSurface(RdpgfxClientContext* context, gdiGfxSurface* surface)
{
	if (!context || !surface || !surface->data)
		return CHANNEL_RC_OK;

	rdpGdi* gdi = (rdpGdi*)context->custom;
	if (!gdi || !gdi->context || !gdi->context->instance)
		return CHANNEL_RC_OK;

	if (!gJavaActivityClass || !gOnRailWindowUpdateMethod)
		return CHANNEL_RC_OK;

	UINT32 width = surface->mappedWidth ? surface->mappedWidth : surface->width;
	if (width > surface->width)
		width = surface->width;

	UINT32 height = surface->mappedHeight ? surface->mappedHeight : surface->height;
	if (height > surface->height)
		height = surface->height;

	if (!android_framebuffer_dimensions_safe(width, height))
	{
		WLog_WARN(TAG, "RAIL surface rejected: unsafe dimensions %" PRIu32 "x%" PRIu32, width,
		          height);
		return CHANNEL_RC_OK;
	}

	JNIEnv* env = nullptr;
	jintArray pixels = nullptr;
	const jboolean attached = jni_attach_thread(&env);
	if (!env)
		goto done;

	const jsize nPixels = (jsize)((UINT64)width * height);
	pixels = (*env)->NewIntArray(env, nPixels);
	if (!pixels || (*env)->ExceptionCheck(env))
		goto done;

	jint* dst = (*env)->GetIntArrayElements(env, pixels, nullptr);
	if (!dst || (*env)->ExceptionCheck(env))
		goto done;

	const BOOL rc = freerdp_image_copy((BYTE*)dst, surface->format, width * 4ull, 0, 0, width,
	                                   height, surface->data, surface->format,
	                                   surface->scanline, 0, 0, nullptr, FREERDP_FLIP_NONE);
	if (rc)
	{
		/* Force coloured pixels opaque (ARGB_8888 would otherwise blend the active window's
		 * frame away), but keep transparent black so menu corners/shadows stay see-through. */
		const size_t total = (size_t)width * height;
		for (size_t i = 0; i < total; i++)
		{
			const UINT32 px = (UINT32)dst[i];
			if ((px & 0x00FFFFFFu) != 0)
				dst[i] = (jint)(px | 0xFF000000u);
		}
	}
	(*env)->ReleaseIntArrayElements(env, pixels, dst, rc ? 0 : JNI_ABORT);
	if (!rc || (*env)->ExceptionCheck(env))
		goto done;

	freerdp* inst = gdi->context->instance;
	(*env)->CallStaticVoidMethod(env, gJavaActivityClass, gOnRailWindowUpdateMethod, (jlong)inst,
	                             (jlong)surface->windowId, (jint)width, (jint)height, pixels);
done:
	if (env)
	{
		if ((*env)->ExceptionCheck(env))
		{
			WLog_ERR(TAG, "Java exception in OnRailWindowUpdate");
			(*env)->ExceptionClear(env);
		}
		if (pixels)
			(*env)->DeleteLocalRef(env, pixels);
	}
	if (attached == JNI_TRUE)
		jni_detach_thread();
	return CHANNEL_RC_OK;
}

static BOOL android_register_pointer(rdpGraphics* graphics)
{
	rdpPointer pointer = WINPR_C_ARRAY_INIT;

	if (!graphics)
		return FALSE;

	pointer.size = sizeof(androidPointer);
	pointer.New = android_Pointer_New;
	pointer.Free = android_Pointer_Free;
	pointer.Set = android_Pointer_Set;
	pointer.SetNull = android_Pointer_SetNull;
	pointer.SetDefault = android_Pointer_SetDefault;
	pointer.SetPosition = android_Pointer_SetPosition;
	graphics_register_pointer(graphics, &pointer);
	return TRUE;
}

/* Keep in sync with LibFreeRDP.EXPERIMENTAL_*. */
#define ANDROID_EXPERIMENTAL_REMOTEAPP 0
#define ANDROID_EXPERIMENTAL_CAMERA 1

static BOOL android_post_connect(freerdp* instance)
{
	WINPR_ASSERT(instance);
	WINPR_ASSERT(instance->context);

	rdpUpdate* update = instance->context->update;
	WINPR_ASSERT(update);

	rdpSettings* settings = instance->context->settings;
	WINPR_ASSERT(settings);

	if (freerdp_settings_get_bool(settings, FreeRDP_RemoteApplicationMode) &&
	    !freerdp_callback_bool_result("OnExperimentalFeature", "(JI)Z", (jlong)instance,
	                                  ANDROID_EXPERIMENTAL_REMOTEAPP))
		return FALSE;

	if (freerdp_dynamic_channel_collection_find(settings, "rdpecam") &&
	    !freerdp_callback_bool_result("OnExperimentalFeature", "(JI)Z", (jlong)instance,
	                                  ANDROID_EXPERIMENTAL_CAMERA))
		return FALSE;

	const UINT32 desktopWidth = freerdp_settings_get_uint32(settings, FreeRDP_DesktopWidth);
	const UINT32 desktopHeight = freerdp_settings_get_uint32(settings, FreeRDP_DesktopHeight);
	if (!android_framebuffer_dimensions_safe(desktopWidth, desktopHeight))
	{
		WLog_ERR(TAG, "rejecting unsafe initial framebuffer dimensions %" PRIu32 "x%" PRIu32,
		         desktopWidth, desktopHeight);
		freerdp_set_last_error_log(instance->context, FREERDP_ERROR_CONNECT_FAILED);
		return FALSE;
	}

	if (!gdi_init(instance, PIXEL_FORMAT_RGBX32))
		return FALSE;

	if (!android_register_pointer(instance->context->graphics))
		return FALSE;

	update->BeginPaint = android_begin_paint;
	update->EndPaint = android_end_paint;
	update->DesktopResize = android_desktop_resize;

	/* Force-enable Unicode keyboard input regardless of what the server advertised in its input
	 * capability set. Real Windows hosts accept TS_UNICODE_KEYBOARD_EVENT (mstsc itself relies on
	 * it for IME / CJK typing), but many servers do NOT set INPUT_FLAG_UNICODE in their Demand
	 * Active caps, so rdp_read_input_capability_set() downgrades FreeRDP_UnicodeInput to FALSE and
	 * libfreerdp/core/input.c then refuses to send ANY Unicode key — which is exactly why typing
	 * Chinese in the app did nothing while ASCII (the scancode path) worked. This runs AFTER the
	 * capability exchange (post_connect), so it overrides that downgrade. A server that genuinely
	 * cannot handle Unicode just drops the PDU; android_process_event() already treats a failed
	 * unicode-key send as NON-FATAL (EVENT_TYPE_KEY_UNICODE -> rc = TRUE), so this can never tear
	 * the session down. It also flips freerdp_is_unicode_input_supported() to TRUE, so the Kotlin
	 * TextInputEncoder takes the unicode path for CJK instead of silently dropping the characters. */
	if (!freerdp_settings_set_bool(settings, FreeRDP_UnicodeInput, TRUE))
		WLog_WARN(TAG, "could not force-enable Unicode keyboard input");

	freerdp_callback("OnSettingsChanged", "(JIII)V", (jlong)instance,
	                 freerdp_settings_get_uint32(settings, FreeRDP_DesktopWidth),
	                 freerdp_settings_get_uint32(settings, FreeRDP_DesktopHeight),
	                 freerdp_settings_get_uint32(settings, FreeRDP_ColorDepth));
	freerdp_callback("OnConnectionSuccess", "(J)V", (jlong)instance);
	return TRUE;
}

static void android_post_disconnect(freerdp* instance)
{
	freerdp_callback("OnDisconnecting", "(J)V", (jlong)instance);
	gdi_free(instance);
}

static void android_post_final_disconnect(freerdp* instance)
{
	WINPR_ASSERT(instance);
	WINPR_ASSERT(instance->context);

	PubSub_UnsubscribeChannelConnected(instance->context->pubSub,
	                                   android_OnChannelConnectedEventHandler);
	PubSub_UnsubscribeChannelDisconnected(instance->context->pubSub,
	                                      android_OnChannelDisconnectedEventHandler);
}

static BOOL android_authenticate_int(freerdp* instance, char** username, char** password,
                                     char** domain, const char* cb_name)
{
	JNIEnv* env = nullptr;
	jboolean attached = jni_attach_thread(&env);
	if (!env || !username || !password || !domain)
	{
		if (attached == JNI_TRUE)
			jni_detach_thread();
		return FALSE;
	}

	jobject jstr1 = create_string_builder(env, *username);
	jobject jstr2 = create_string_builder(env, *domain);
	jobject jstr3 = create_string_builder(env, *password);
	jboolean res = JNI_FALSE;
	if (jstr1 && jstr2 && jstr3 && !(*env)->ExceptionCheck(env))
	{
		res = freerdp_callback_bool_result(cb_name,
		                                  "(JLjava/lang/StringBuilder;"
		                                  "Ljava/lang/StringBuilder;"
		                                  "Ljava/lang/StringBuilder;)Z",
		                                  (jlong)instance, jstr1, jstr2, jstr3);
	}

	if (res == JNI_TRUE)
	{
		char* newUsername = get_string_from_string_builder(env, jstr1);
		char* newDomain = get_string_from_string_builder(env, jstr2);
		char* newPassword = get_string_from_string_builder(env, jstr3);
		if (!newUsername || !newDomain || !newPassword)
		{
			free(newUsername);
			free(newDomain);
			free(newPassword);
			res = JNI_FALSE;
		}
		else
		{
			free(*username);
			*username = newUsername;
			free(*domain);
			*domain = newDomain;
			free(*password);
			*password = newPassword;
		}
	}

	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	if (jstr1)
		(*env)->DeleteLocalRef(env, jstr1);
	if (jstr2)
		(*env)->DeleteLocalRef(env, jstr2);
	if (jstr3)
		(*env)->DeleteLocalRef(env, jstr3);
	if (attached == JNI_TRUE)
		jni_detach_thread();

	return ((res == JNI_TRUE) ? TRUE : FALSE);
}

static BOOL android_authenticate_ex(freerdp* instance, char** username, char** password,
                                    char** domain, rdp_auth_reason reason)
{
	switch (reason)
	{
		case AUTH_NLA:
		case AUTH_TLS:
		case AUTH_RDP:
			return android_authenticate_int(instance, username, password, domain, "OnAuthenticate");
		case GW_AUTH_HTTP:
		case GW_AUTH_RDG:
		case GW_AUTH_RPC:
			return android_authenticate_int(instance, username, password, domain,
			                                "OnGatewayAuthenticate");
		default:
			return FALSE;
	}
}

static DWORD android_verify_certificate_ex(freerdp* instance, const char* host, UINT16 port,
                                           const char* common_name, const char* subject,
                                           const char* issuer, const char* fingerprint, DWORD flags)
{
	JNIEnv* env = nullptr;
	jboolean attached = jni_attach_thread(&env);
	if (!env)
		return 0;

	jstring jstr0 = jniNewStringUTF(env, host ? host : "", -1);
	jstring jstr1 = jniNewStringUTF(env, common_name ? common_name : "", -1);
	jstring jstr2 = jniNewStringUTF(env, subject ? subject : "", -1);
	jstring jstr3 = jniNewStringUTF(env, issuer ? issuer : "", -1);
	jstring jstr4 = jniNewStringUTF(env, fingerprint ? fingerprint : "", -1);
	jint res = 0;
	if (jstr0 && jstr1 && jstr2 && jstr3 && jstr4 && !(*env)->ExceptionCheck(env))
	{
		res = freerdp_callback_int_result("OnVerifyCertificateEx",
		                                  "(JLjava/lang/String;JLjava/lang/String;Ljava/lang/"
		                                  "String;Ljava/lang/String;Ljava/lang/String;J)I",
		                                  (jlong)instance, jstr0, (jlong)port, jstr1, jstr2, jstr3,
		                                  jstr4, (jlong)flags);
	}
	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	if (jstr0)
		(*env)->DeleteLocalRef(env, jstr0);
	if (jstr1)
		(*env)->DeleteLocalRef(env, jstr1);
	if (jstr2)
		(*env)->DeleteLocalRef(env, jstr2);
	if (jstr3)
		(*env)->DeleteLocalRef(env, jstr3);
	if (jstr4)
		(*env)->DeleteLocalRef(env, jstr4);

	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

static DWORD android_verify_changed_certificate_ex(freerdp* instance, const char* host, UINT16 port,
                                                   const char* common_name, const char* subject,
                                                   const char* issuer, const char* new_fingerprint,
                                                   const char* old_subject, const char* old_issuer,
                                                   const char* old_fingerprint, DWORD flags)
{
	JNIEnv* env = nullptr;
	jboolean attached = jni_attach_thread(&env);
	if (!env)
		return 0;
	jstring refs[8] = {
		jniNewStringUTF(env, host ? host : "", -1),
		jniNewStringUTF(env, common_name ? common_name : "", -1),
		jniNewStringUTF(env, subject ? subject : "", -1),
		jniNewStringUTF(env, issuer ? issuer : "", -1),
		jniNewStringUTF(env, new_fingerprint ? new_fingerprint : "", -1),
		jniNewStringUTF(env, old_subject ? old_subject : "", -1),
		jniNewStringUTF(env, old_issuer ? old_issuer : "", -1),
		jniNewStringUTF(env, old_fingerprint ? old_fingerprint : "", -1),
	};
	jint res = 0;
	BOOL valid = !(*env)->ExceptionCheck(env);
	for (size_t x = 0; x < ARRAYSIZE(refs); x++)
		valid = valid && refs[x] != nullptr;
	if (valid)
	{
		res = freerdp_callback_int_result(
		    "OnVerifyChangedCertificateEx",
		    "(JLjava/lang/String;JLjava/lang/String;Ljava/lang/"
		    "String;Ljava/lang/String;Ljava/lang/String;"
		    "Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;J)I",
		    (jlong)instance, refs[0], (jlong)port, refs[1], refs[2], refs[3], refs[4], refs[5],
		    refs[6], refs[7], (jlong)flags);
	}
	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	for (size_t x = 0; x < ARRAYSIZE(refs); x++)
	{
		if (refs[x])
			(*env)->DeleteLocalRef(env, refs[x]);
	}

	if (attached == JNI_TRUE)
		jni_detach_thread();

	return res;
}

WINPR_ATTR_NODISCARD
static SSIZE_T android_retry_dialog(freerdp* instance, const char* what, size_t current,
                                    void* userarg)
{
	WINPR_ASSERT(instance);
	WINPR_ASSERT(what);
	androidContext* afc = (androidContext*)instance->context;
	WINPR_ASSERT(afc);

	SSIZE_T delay = client_common_retry_dialog(instance, what, current, userarg);
	if ((delay < 0) || (strcmp(what, "connection") != 0))
		return delay;

	if (delay > ANDROID_RECONNECT_MAX_DELAY_MS)
		delay = ANDROID_RECONNECT_MAX_DELAY_MS;

	if (afc->foregroundEvent && WaitForSingleObject(afc->foregroundEvent, INFINITE) != WAIT_OBJECT_0)
		return -1;
	if (freerdp_get_last_error(instance->context) == FREERDP_ERROR_CONNECT_CANCELLED)
		return -1;

	return delay;
}

static int android_verify_x509_certificate(freerdp* instance, const BYTE* data, size_t length,
                                           const char* hostname, UINT16 port, DWORD flags)
{
	if (!instance || !data || length == 0 || length > ANDROID_X509_MAX_PEM_BYTES)
		return 0;

	char* pem = (char*)calloc(length + 1ull, sizeof(char));
	if (!pem)
		return 0;
	memcpy(pem, data, length);

	rdpCertificate* cert = freerdp_certificate_new_from_pem(pem);
	free(pem);
	if (!cert)
		return 0;

	char* commonName = freerdp_certificate_get_common_name(cert, nullptr);
	char* subject = freerdp_certificate_get_subject(cert);
	char* issuer = freerdp_certificate_get_issuer(cert);
	char* fingerprint = freerdp_certificate_get_fingerprint(cert);

	const DWORD result = android_verify_certificate_ex(
	    instance, hostname, port, commonName ? commonName : "", subject ? subject : "",
	    issuer ? issuer : "", fingerprint ? fingerprint : "", flags);

	free(commonName);
	free(subject);
	free(issuer);
	free(fingerprint);
	freerdp_certificate_free(cert);
	return (int)result;
}

static int android_freerdp_run(freerdp* instance)
{
	WINPR_ASSERT(instance);

	DWORD status = CHANNEL_RC_OK;
	HANDLE handles[MAXIMUM_WAIT_OBJECTS];
	HANDLE inputEvent = nullptr;
	rdpContext* context = instance->context;
	WINPR_ASSERT(context);

	inputEvent = android_get_handle(instance);

	while (!freerdp_shall_disconnect_context(context))
	{
		DWORD count = 0;

		handles[count++] = inputEvent;

		DWORD tmp = freerdp_get_event_handles(context, &handles[count], 64 - count);

		if (tmp == 0)
		{
			WLog_ERR(TAG, "freerdp_get_event_handles failed");
			status = freerdp_get_last_error(context);
			if (status == CHANNEL_RC_OK)
				status = GetLastError();
			if (status == CHANNEL_RC_OK)
				status = ERROR_INTERNAL_ERROR;
			break;
		}

		count += tmp;
		const DWORD waitStatus = WaitForMultipleObjects(count, handles, FALSE, INFINITE);

		if (waitStatus == WAIT_FAILED)
		{
			WLog_ERR(TAG, "WaitForMultipleObjects failed with %u [%08X]", waitStatus,
			         (unsigned)GetLastError());
			status = GetLastError();
			if (status == CHANNEL_RC_OK)
				status = WAIT_FAILED;
			break;
		}

		if (!freerdp_check_event_handles(context))
		{
			if (!client_auto_reconnect(instance))
			{
				if (freerdp_shall_disconnect_context(context) &&
				    freerdp_get_last_error(context) == FREERDP_ERROR_CONNECT_CANCELLED)
				{
					status = CHANNEL_RC_OK;
					break;
				}
				WLog_ERR(TAG, "Failed to check FreeRDP file descriptor");
				status = freerdp_get_last_error(context);
				if (status == CHANNEL_RC_OK)
					status = GetLastError();
				if (status == CHANNEL_RC_OK)
					status = ERROR_INTERNAL_ERROR;
				break;
			}
		}

		if (freerdp_shall_disconnect_context(instance->context))
		{
			status = CHANNEL_RC_OK;
			break;
		}

		if (android_check_handle(instance) != TRUE)
		{
			if (freerdp_shall_disconnect_context(context) ||
			    freerdp_get_last_error(context) == FREERDP_ERROR_CONNECT_CANCELLED)
			{
				status = CHANNEL_RC_OK;
				break;
			}
			WLog_ERR(TAG, "Failed to check android file descriptor");
			status = GetLastError();
			if (status == CHANNEL_RC_OK)
				status = ERROR_INTERNAL_ERROR;
			break;
		}
	}

	WLog_INFO(TAG, "Prepare shutdown...");

	return status;
}

static DWORD WINAPI android_thread_func(LPVOID param)
{
	DWORD status = ERROR_BAD_ARGUMENTS;
	freerdp* instance = param;
	WLog_DBG(TAG, "Start...");

	WINPR_ASSERT(instance);
	WINPR_ASSERT(instance->context);

	if (freerdp_client_start(instance->context) != CHANNEL_RC_OK)
		goto fail;

	WLog_DBG(TAG, "Connect...");

	if (!freerdp_connect(instance))
	{
		status = freerdp_get_last_error(instance->context);
		if (status == CHANNEL_RC_OK)
			status = GetLastError();
		if (status == CHANNEL_RC_OK)
			status = FREERDP_ERROR_CONNECT_FAILED;
	}
	else
	{
		status = android_freerdp_run(instance);
		WLog_DBG(TAG, "Disconnect...");

		if (!freerdp_disconnect(instance) && status == CHANNEL_RC_OK)
		{
			status = freerdp_get_last_error(instance->context);
			if (status == CHANNEL_RC_OK)
				status = GetLastError();
			if (status == CHANNEL_RC_OK)
				status = ERROR_INTERNAL_ERROR;
		}
	}

	WLog_DBG(TAG, "Stop...");

	{
		const DWORD stopStatus = freerdp_client_stop(instance->context);
		if (stopStatus != CHANNEL_RC_OK)
		{
			if (status == CHANNEL_RC_OK)
				status = stopStatus;
			goto fail;
		}
	}

fail:
	WLog_DBG(TAG, "Session ended with %08" PRIX32 "", status);

	if (status == CHANNEL_RC_OK)
		freerdp_callback("OnDisconnected", "(J)V", (jlong)instance);
	else
		freerdp_callback("OnConnectionFailure", "(J)V", (jlong)instance);

	WLog_DBG(TAG, "Quit.");
	ExitThread(status);
	return status;
}

typedef struct
{
	freerdp* instance;
	HANDLE worker;
} androidDeferredFree;

static void android_finalize_instance(freerdp* instance, HANDLE worker)
{
	if (!instance || !instance->context)
		return;

	androidContext* ctx = (androidContext*)instance->context;
	ctx->thread = nullptr;
	if (worker)
		(void)CloseHandle(worker);
	freerdp_client_context_free(instance->context);
}

static DWORD WINAPI android_deferred_free_thread(LPVOID param)
{
	androidDeferredFree* deferred = (androidDeferredFree*)param;
	if (!deferred)
		return ERROR_INVALID_PARAMETER;

	const DWORD status = WaitForSingleObject(deferred->worker, INFINITE);
	if (status == WAIT_OBJECT_0)
		android_finalize_instance(deferred->instance, deferred->worker);
	else
		WLog_ERR(TAG, "deferred native cleanup wait failed; leaking context to avoid use-after-free");
	free(deferred);
	return status;
}

static BOOL android_client_new(freerdp* instance, rdpContext* context)
{
	WINPR_ASSERT(instance);
	WINPR_ASSERT(context);

	if (!android_event_queue_init(instance))
		return FALSE;

	androidContext* afc = (androidContext*)context;
	afc->foregroundEvent = CreateEvent(nullptr, TRUE, TRUE, nullptr);
	if (!afc->foregroundEvent)
		return FALSE;

	instance->PreConnect = android_pre_connect;
	instance->PostConnect = android_post_connect;
	instance->RetryDialog = android_retry_dialog;
	instance->PostDisconnect = android_post_disconnect;
	instance->PostFinalDisconnect = android_post_final_disconnect;
	instance->AuthenticateEx = android_authenticate_ex;
	instance->VerifyCertificateEx = android_verify_certificate_ex;
	instance->VerifyChangedCertificateEx = android_verify_changed_certificate_ex;
	instance->VerifyX509Certificate = android_verify_x509_certificate;
	instance->LogonErrorInfo = nullptr;
	return TRUE;
}

static void android_client_free(freerdp* instance, rdpContext* context)
{
	if (!context)
		return;

	androidContext* afc = (androidContext*)context;
	if (afc->foregroundEvent && !CloseHandle(afc->foregroundEvent))
		WLog_WARN(TAG, "CloseHandle failed");

	android_event_queue_uninit(instance);
}

static int RdpClientEntry(RDP_CLIENT_ENTRY_POINTS* pEntryPoints)
{
	WINPR_ASSERT(pEntryPoints);

	ZeroMemory(pEntryPoints, sizeof(RDP_CLIENT_ENTRY_POINTS));

	pEntryPoints->Version = RDP_CLIENT_INTERFACE_VERSION;
	pEntryPoints->Size = sizeof(RDP_CLIENT_ENTRY_POINTS_V1);
	pEntryPoints->GlobalInit = nullptr;
	pEntryPoints->GlobalUninit = nullptr;
	pEntryPoints->ContextSize = sizeof(androidContext);
	pEntryPoints->ClientNew = android_client_new;
	pEntryPoints->ClientFree = android_client_free;
	pEntryPoints->ClientStart = nullptr;
	pEntryPoints->ClientStop = nullptr;
	return 0;
}

static pthread_mutex_t gHomeEnvLock = PTHREAD_MUTEX_INITIALIZER;
static BOOL gHomeEnvInitialized = FALSE;

static BOOL android_ensure_home_env(const char* homeDir)
{
	if (!homeDir || homeDir[0] == '\0')
		return FALSE;

	pthread_mutex_lock(&gHomeEnvLock);
	if (gHomeEnvInitialized)
	{
		pthread_mutex_unlock(&gHomeEnvLock);
		return TRUE;
	}

	const char* existing = getenv("HOME");
	if (existing && strcmp(existing, homeDir) == 0)
	{
		gHomeEnvInitialized = TRUE;
		pthread_mutex_unlock(&gHomeEnvLock);
		return TRUE;
	}

	const int rc = setenv("HOME", homeDir, 1);
	if (rc == 0)
	{
		gHomeEnvInitialized = TRUE;
	}
	else
	{
		char ebuffer[256] = WINPR_C_ARRAY_INIT;
		WLog_FATAL(TAG, "Failed to set environment HOME=%s %s [%d]", homeDir,
		           winpr_strerror(errno, ebuffer, sizeof(ebuffer)), errno);
	}
	pthread_mutex_unlock(&gHomeEnvLock);
	return rc == 0;
}

JNIEXPORT jlong JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1new(
    JNIEnv* env, jclass cls, jobject context)
{
	WINPR_UNUSED(cls);
	if (!env || !context)
		return (jlong)0;

	jclass contextClass = nullptr;
	jclass fileClass = nullptr;
	jobject filesDirObj = nullptr;
	jmethodID getFilesDirID = nullptr;
	jmethodID getAbsolutePathID = nullptr;
	jstring path = nullptr;
	char* envStr = nullptr;
	rdpContext* ctx = nullptr;
	jlong result = 0;
	RDP_CLIENT_ENTRY_POINTS clientEntryPoints = WINPR_C_ARRAY_INIT;
#if defined(WITH_GPROF)
	setenv("CPUPROFILE_FREQUENCY", "200", 1);
	monstartup("libfreerdp-android.so");
#endif
	contextClass = (*env)->FindClass(env, JAVA_CONTEXT_CLASS);
	fileClass = (*env)->FindClass(env, JAVA_FILE_CLASS);

	if (!contextClass || !fileClass)
	{
		WLog_FATAL(TAG, "Failed to load class references %s=%p, %s=%p", JAVA_CONTEXT_CLASS,
		           (void*)contextClass, JAVA_FILE_CLASS, (void*)fileClass);
		goto fail;
	}

	getFilesDirID =
	    (*env)->GetMethodID(env, contextClass, "getFilesDir", "()L" JAVA_FILE_CLASS ";");

	if (!getFilesDirID)
	{
		WLog_FATAL(TAG, "Failed to find method ID getFilesDir ()L" JAVA_FILE_CLASS ";");
		goto fail;
	}

	getAbsolutePathID =
	    (*env)->GetMethodID(env, fileClass, "getAbsolutePath", "()Ljava/lang/String;");

	if (!getAbsolutePathID)
	{
		WLog_FATAL(TAG, "Failed to find method ID getAbsolutePath ()Ljava/lang/String;");
		goto fail;
	}

	filesDirObj = (*env)->CallObjectMethod(env, context, getFilesDirID);

	if (!filesDirObj || (*env)->ExceptionCheck(env))
	{
		WLog_FATAL(TAG, "Failed to call getFilesDir");
		goto fail;
	}

	path = (*env)->CallObjectMethod(env, filesDirObj, getAbsolutePathID);

	if (!path || (*env)->ExceptionCheck(env))
	{
		WLog_FATAL(TAG, "Failed to call getAbsolutePath");
		goto fail;
	}

	envStr = jniStringToUtf8(env, path, nullptr);
	if (!envStr)
	{
		WLog_FATAL(TAG, "Failed to convert files directory to UTF-8");
		goto fail;
	}

	if (!android_ensure_home_env(envStr))
		goto fail;

	RdpClientEntry(&clientEntryPoints);
	ctx = freerdp_client_context_new(&clientEntryPoints);

	if (!ctx)
		goto fail;

	result = (jlong)ctx->instance;
fail:
	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	free(envStr);
	if (path)
		(*env)->DeleteLocalRef(env, path);
	if (filesDirObj)
		(*env)->DeleteLocalRef(env, filesDirObj);
	if (fileClass)
		(*env)->DeleteLocalRef(env, fileClass);
	if (contextClass)
		(*env)->DeleteLocalRef(env, contextClass);
	return result;
}

JNIEXPORT void JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1free(
    JNIEnv* env, jclass cls, jlong instance)
{
	freerdp* inst = (freerdp*)instance;

	if (inst)
	{
		androidContext* ctx = (androidContext*)inst->context;
		if (inst->context)
			(void)freerdp_abort_connect_context(inst->context);

		/* Never release a context while its worker can still execute callbacks. A bounded wait
		 * prevents an unresponsive server/plugin from hanging the Java cleanup thread forever. */
		if (ctx && ctx->thread)
		{
			const DWORD status = WaitForSingleObject(ctx->thread, ANDROID_NATIVE_SHUTDOWN_WAIT_MS);
			if (status == WAIT_TIMEOUT)
			{
				androidDeferredFree* deferred =
				    (androidDeferredFree*)calloc(1, sizeof(androidDeferredFree));
				if (deferred)
				{
					deferred->instance = inst;
					deferred->worker = ctx->thread;
					HANDLE reaper =
					    CreateThread(nullptr, 0, android_deferred_free_thread, deferred, 0, nullptr);
					if (reaper)
					{
						WLog_WARN(TAG, "native worker did not stop within timeout; cleanup deferred");
						(void)CloseHandle(reaper);
						return;
					}
					free(deferred);
				}
				WLog_ERR(TAG, "could not start deferred cleanup; leaking context to avoid use-after-free");
				return;
			}
			if (status != WAIT_OBJECT_0)
			{
				WLog_ERR(TAG, "native worker wait failed; leaking context to avoid use-after-free");
				return;
			}
		}
		android_finalize_instance(inst, ctx ? ctx->thread : nullptr);
	}

#if defined(WITH_GPROF)
	moncleanup();
#endif
}

JNIEXPORT void JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1set_1foreground(
    JNIEnv* env, jclass cls, jlong instance, jboolean foreground)
{
	freerdp* inst = (freerdp*)instance;

	if (inst && inst->context)
	{
		androidContext* afc = (androidContext*)inst->context;
		if (afc->foregroundEvent &&
		    !(foreground ? SetEvent(afc->foregroundEvent) : ResetEvent(afc->foregroundEvent)))
			WLog_WARN(TAG, "failed to update the foreground event");
	}
}

JNIEXPORT jstring JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1last_1error_1string(JNIEnv* env,
                                                                                   jclass cls,
                                                                                   jlong instance)
{
	WINPR_UNUSED(cls);
	if (!env)
		return nullptr;
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context)
		return jniNewStringUTF(env, "", 0);

	return jniNewStringUTF(
	    env, freerdp_get_last_error_string(freerdp_get_last_error(inst->context)), -1);
}

JNIEXPORT jlong JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1last_1error_1code(JNIEnv* env,
                                                                                 jclass cls,
                                                                                 jlong instance)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context)
		return 0;

	return (jlong)freerdp_get_last_error(inst->context);
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1parse_1arguments(JNIEnv* env, jclass cls,
                                                                           jlong instance,
                                                                           jobjectArray arguments)
{
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;

	if (!env || !inst || !inst->context || !arguments)
		return JNI_FALSE;

	const jsize count = (*env)->GetArrayLength(env, arguments);
	if (count < 1 || count > ANDROID_COMMAND_LINE_MAX_ARGS)
		return JNI_FALSE;
	char** argv = (char**)calloc((size_t)count + 1ull, sizeof(char*));
	if (!argv)
		return JNI_FALSE;

	jboolean result = JNI_FALSE;
	size_t totalArgBytes = 0;
	for (jsize i = 0; i < count; i++)
	{
		jstring str = (jstring)(*env)->GetObjectArrayElement(env, arguments, i);
		size_t argLength = 0;
		if (!str || (*env)->ExceptionCheck(env))
			goto fail;
		const jsize utf16Length = (*env)->GetStringLength(env, str);
		if ((*env)->ExceptionCheck(env) || utf16Length < 0 ||
		    (size_t)utf16Length > ANDROID_COMMAND_LINE_MAX_UTF16_CHARS)
		{
			(*env)->DeleteLocalRef(env, str);
			goto fail;
		}
		argv[i] = jniStringToUtf8(env, str, &argLength);
		(*env)->DeleteLocalRef(env, str);
		if (!argv[i] || argLength > ANDROID_COMMAND_LINE_MAX_UTF8_BYTES ||
		    totalArgBytes > ANDROID_COMMAND_LINE_MAX_UTF8_BYTES - argLength)
			goto fail;
		totalArgBytes += argLength;
	}

	const DWORD status =
	    freerdp_client_settings_parse_command_line(inst->context->settings, count, argv, FALSE);
	result = (status == 0) ? JNI_TRUE : JNI_FALSE;

fail:
	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	for (jsize i = 0; i < count; i++)
		free(argv[i]);
	free(argv);
	return result;
}

JNIEXPORT jboolean JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1connect(
    JNIEnv* env, jclass cls, jlong instance)
{
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context)
	{
		WLog_FATAL(TAG, "(env=%p, cls=%p, instance=%" PRId64, (void*)env, (void*)cls,
		           (int64_t)instance);
		return JNI_FALSE;
	}

	androidContext* ctx = (androidContext*)inst->context;

	if (!(ctx->thread = CreateThread(nullptr, 0, android_thread_func, inst, 0, nullptr)))
	{
		return JNI_FALSE;
	}

	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1disconnect(
    JNIEnv* env, jclass cls, jlong instance)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context)
	{
		WLog_WARN(TAG, "disconnect called without a live native context");
		return JNI_FALSE;
	}

	/* Abort a handshake before queueing the normal event: before the main loop starts there is no
	 * consumer for the Android event handle, so event-only cancellation can hang indefinitely. */
	const BOOL aborted = freerdp_abort_connect_context(inst->context);
	ANDROID_EVENT* event = (ANDROID_EVENT*)android_event_disconnect_new();

	if (!event)
		return aborted ? JNI_TRUE : JNI_FALSE;

	BOOL queued = TRUE;
	if (!android_push_event(inst, event))
	{
		android_event_free((ANDROID_EVENT*)event);
		queued = FALSE;
	}

	/* The abort keeps an existing error, so force the cancel and wake any held reconnect. */
	freerdp_set_last_error_log(inst->context, FREERDP_ERROR_CONNECT_CANCELLED);
	androidContext* ctx = (androidContext*)inst->context;
	if (ctx->foregroundEvent && !SetEvent(ctx->foregroundEvent))
		WLog_WARN(TAG, "SetEvent failed");

	return (aborted || queued) ? JNI_TRUE : JNI_FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1update_1graphics(JNIEnv* env, jclass cls,
                                                                           jlong instance,
                                                                           jobject bitmap, jint x,
                                                                           jint y, jint width,
                                                                           jint height)
{
	WINPR_UNUSED(cls);
	UINT32 DstFormat;
	jboolean rc;
	int ret;
	void* pixels = nullptr;
	AndroidBitmapInfo info = WINPR_C_ARRAY_INIT;
	freerdp* inst = (freerdp*)instance;

	if (!env || !inst || !inst->context || !bitmap)
	{
		WLog_WARN(TAG, "updateGraphics called with an invalid native instance or bitmap");
		return JNI_FALSE;
	}

	rdpGdi* gdi = inst->context->gdi;
	if (!gdi || !gdi->primary_buffer || width <= 0 || height <= 0 || x < 0 || y < 0 ||
	    (INT64)x + width > gdi->width || (INT64)y + height > gdi->height)
	{
		WLog_WARN(TAG, "updateGraphics rejected out-of-bounds source rectangle");
		return JNI_FALSE;
	}

	if ((ret = AndroidBitmap_getInfo(env, bitmap, &info)) < 0)
	{
		WLog_FATAL(TAG, "AndroidBitmap_getInfo() failed ! error=%d", ret);
		return JNI_FALSE;
	}
	if ((UINT64)x + (UINT32)width > info.width || (UINT64)y + (UINT32)height > info.height)
	{
		WLog_WARN(TAG, "updateGraphics rejected out-of-bounds destination rectangle");
		return JNI_FALSE;
	}

	if ((ret = AndroidBitmap_lockPixels(env, bitmap, &pixels)) < 0)
	{
		WLog_FATAL(TAG, "AndroidBitmap_lockPixels() failed ! error=%d", ret);
		return JNI_FALSE;
	}

	rc = JNI_TRUE;

	switch (info.format)
	{
		case ANDROID_BITMAP_FORMAT_RGBA_8888:
			DstFormat = PIXEL_FORMAT_RGBX32;
			break;

		case ANDROID_BITMAP_FORMAT_RGB_565:
			DstFormat = PIXEL_FORMAT_RGB16;
			break;

		case ANDROID_BITMAP_FORMAT_RGBA_4444:
		case ANDROID_BITMAP_FORMAT_A_8:
		case ANDROID_BITMAP_FORMAT_NONE:
		default:
			rc = JNI_FALSE;
			break;
	}

	if (rc)
	{
		rc = freerdp_image_copy(pixels, DstFormat, info.stride, x, y, width, height,
		                        gdi->primary_buffer, gdi->dstFormat, gdi->stride, x, y,
		                        &gdi->palette, FREERDP_FLIP_NONE);
	}

	if ((ret = AndroidBitmap_unlockPixels(env, bitmap)) < 0)
	{
		WLog_FATAL(TAG, "AndroidBitmap_unlockPixels() failed ! error=%d", ret);
		return JNI_FALSE;
	}

	return rc;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1key_1event(JNIEnv* env, jclass cls,
                                                                           jlong instance,
                                                                           jint keycode,
                                                                           jboolean down)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	DWORD scancode;
	ANDROID_EVENT* event;
	freerdp* inst = (freerdp*)instance;
	if (!inst || !inst->context || keycode < 0 || keycode > 0x1FF)
		return JNI_FALSE;
	scancode = GetVirtualScanCodeFromVirtualKeyCode(keycode, 4);
	if ((scancode & 0xFFu) == 0)
		return JNI_FALSE;
	int flags = (down == JNI_TRUE) ? KBD_FLAGS_DOWN : KBD_FLAGS_RELEASE;
	flags |= (scancode & KBDEXT) ? KBD_FLAGS_EXTENDED : 0;
	event = (ANDROID_EVENT*)android_event_key_new(flags, scancode & 0xFF);

	if (!event)
		return JNI_FALSE;

	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}

	WLog_DBG(TAG, "keyboard event queued");
	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1unicodekey_1event(
    JNIEnv* env, jclass cls, jlong instance, jint keycode, jboolean down)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	ANDROID_EVENT* event;
	freerdp* inst = (freerdp*)instance;
	if (!inst || !inst->context || keycode < 0 || keycode > UINT16_MAX)
		return JNI_FALSE;
	UINT16 flags = (down == JNI_TRUE) ? 0 : KBD_FLAGS_RELEASE;
	event = (ANDROID_EVENT*)android_event_unicodekey_new(flags, keycode);

	if (!event)
		return JNI_FALSE;

	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}

	WLog_DBG(TAG, "unicode keyboard event queued");
	return JNI_TRUE;
}

/* Leaves the choice between the character and the key's scancode to
 * freerdp_client_send_key_as_unicode, as the X11 and SDL clients do. */
JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1key_1as_1unicode_1event(
    JNIEnv* env, jclass cls, jlong instance, jint keycode, jstring text, jint modmask,
    jboolean down)
{
	/* LibFreeRDP.KBD_MOD_* in Java mirror these values. */
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_LSHIFT == 0x01);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_RSHIFT == 0x02);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_LMENU == 0x04);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_RMENU == 0x08);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_LCONTROL == 0x10);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_RCONTROL == 0x20);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_LWIN == 0x40);
	WINPR_STATIC_ASSERT(FREERDP_CLIENT_KBD_MOD_RWIN == 0x80);

	freerdp* inst = (freerdp*)instance;
	const DWORD scancode = GetVirtualScanCodeFromVirtualKeyCode((DWORD)keycode, 4);
	const UINT16 flags = (down == JNI_TRUE) ? 0 : KBD_FLAGS_RELEASE;
	const jsize len = text ? (*env)->GetStringLength(env, text) : 0;
	const jchar* chars = (len > 0) ? (*env)->GetStringChars(env, text, nullptr) : nullptr;
	ANDROID_EVENT* event = (ANDROID_EVENT*)android_event_key_as_unicode_new(
	    flags, scancode, (const WCHAR*)chars, chars ? (size_t)len : 0, modmask);

	if (chars)
		(*env)->ReleaseStringChars(env, text, chars);

	if (!event)
		return JNI_FALSE;

	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}

	WLog_DBG(TAG,
	         "send_key_as_unicode_event: %" PRIu32 ", %" PRId32 " UTF-16 units, 0x%02" PRIX32
	         ", %d",
	         scancode, (INT32)len, (UINT32)modmask, flags);
	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1is_1unicode_1input_1supported(
    JNIEnv* env, jclass cls, jlong instance)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context || !inst->context->settings)
		return JNI_FALSE;

	if (!freerdp_settings_get_bool(inst->context->settings, FreeRDP_UnicodeInput))
		return JNI_FALSE;

	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1cursor_1event(
    JNIEnv* env, jclass cls, jlong instance, jint x, jint y, jint flags)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	ANDROID_EVENT* event;
	freerdp* inst = (freerdp*)instance;
	if (!inst || !inst->context || x < 0 || x > UINT16_MAX || y < 0 || y > UINT16_MAX ||
	    flags < 0 || flags > UINT16_MAX)
		return JNI_FALSE;
	event = (ANDROID_EVENT*)android_event_cursor_new(flags, x, y);

	if (!event)
		return JNI_FALSE;

	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}

	WLog_DBG(TAG, "send_cursor_event: (%d, %d), %d", x, y, flags);
	return JNI_TRUE;
}

static jboolean android_push_clipboard_event(freerdp* inst, const void* data, size_t data_length,
                                             const char* mimeType)
{
	ANDROID_EVENT* event = (ANDROID_EVENT*)android_event_clipboard_new(data, data_length, mimeType);
	if (!event)
		return JNI_FALSE;
	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}
	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1clipboard_1data(JNIEnv* env,
                                                                                jclass cls,
                                                                                jlong instance,
                                                                                jstring jdata)
{
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;
	if (!inst || !inst->context || !env || !jdata)
		return JNI_FALSE;

	const jsize utf16Length = (*env)->GetStringLength(env, jdata);
	if (utf16Length < 0 || (size_t)utf16Length > ANDROID_CLIPBOARD_MAX_UTF16_CHARS)
		return JNI_FALSE;
	size_t dataLength = 0;
	char* data = jniStringToUtf8(env, jdata, &dataLength);
	if (!data || dataLength >= ANDROID_CLIPBOARD_MAX_UTF8_BYTES)
	{
		free(data);
		return JNI_FALSE;
	}

	const jboolean ret = android_push_clipboard_event(inst, data, dataLength, "text/plain");
	if (ret == JNI_TRUE)
		WLog_DBG(TAG, "clipboard event queued (%" PRIuz " bytes)", dataLength);
	free(data);

	return ret;
}

static BOOL android_is_image_mime_supported(const char* mimeType)
{
	if (!mimeType)
		return FALSE;
	if (strcmp(mimeType, "image/png") == 0)
		return winpr_image_format_is_supported(WINPR_IMAGE_PNG);
	if (strcmp(mimeType, "image/jpeg") == 0 || strcmp(mimeType, "image/jpg") == 0)
		return winpr_image_format_is_supported(WINPR_IMAGE_JPEG);
	if (strcmp(mimeType, "image/webp") == 0)
		return winpr_image_format_is_supported(WINPR_IMAGE_WEBP);
	return FALSE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1clipboard_1image_1data(
    JNIEnv* env, jclass cls, jlong instance, jbyteArray jdata, jstring jmimeType)
{
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;
	if (!env || !inst || !inst->context || !jdata || !jmimeType)
		return JNI_FALSE;

	const jsize data_length = (*env)->GetArrayLength(env, jdata);
	if (data_length <= 0 || (size_t)data_length > ANDROID_CLIPBOARD_MAX_UTF8_BYTES)
		return JNI_FALSE;
	jbyte* data = (*env)->GetByteArrayElements(env, jdata, nullptr);
	char* mimeType = jniStringToUtf8(env, jmimeType, nullptr);
	jboolean ret = JNI_FALSE;
	if (data && android_is_image_mime_supported(mimeType))
		ret = android_push_clipboard_event(inst, data, (size_t)data_length, mimeType);

	free(mimeType);
	if (data)
		(*env)->ReleaseByteArrayElements(env, jdata, data, JNI_ABORT);
	if ((*env)->ExceptionCheck(env))
		(*env)->ExceptionClear(env);
	return ret;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1monitor_1layout(
    JNIEnv* env, jclass cls, jlong instance, jint width, jint height)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;

	if (!inst || !inst->context || !android_framebuffer_dimensions_safe((UINT32)width, (UINT32)height))
		return JNI_FALSE;

	androidContext* afc = (androidContext*)inst->context;
	if (!android_disp_is_ready(afc))
		return JNI_FALSE;

	ANDROID_EVENT_MONITOR_LAYOUT* event =
	    android_event_monitor_layout_new((UINT32)width, (UINT32)height);
	if (!event)
		return JNI_FALSE;
	if (!android_push_event(inst, (ANDROID_EVENT*)event))
	{
		android_event_free((ANDROID_EVENT*)event);
		return JNI_FALSE;
	}

	/* TRUE means the display channel was ready at enqueue time and the worker queue accepted the
	 * request. SessionViewModel still waits for OnGraphicsResize before considering it delivered. */
	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1send_1touch(
    JNIEnv* env, jclass cls, jlong instance, jint contactId, jint x, jint y, jint action)
{
	WINPR_UNUSED(env);
	WINPR_UNUSED(cls);
	ANDROID_EVENT* event;
	freerdp* inst = (freerdp*)instance;
	if (!inst || !inst->context || contactId < 0 || contactId > 9 || x < 0 || y < 0 ||
	    x >= (jint)ANDROID_FRAMEBUFFER_MAX_DIMENSION ||
	    y >= (jint)ANDROID_FRAMEBUFFER_MAX_DIMENSION ||
	    (action != ANDROID_TOUCH_DOWN && action != ANDROID_TOUCH_MOVE &&
	     action != ANDROID_TOUCH_UP))
		return JNI_FALSE;
	event = (ANDROID_EVENT*)android_event_touch_new(contactId, x, y, action);

	if (!event)
		return JNI_FALSE;

	if (!android_push_event(inst, event))
	{
		android_event_free(event);
		return JNI_FALSE;
	}

	WLog_DBG(TAG, "send_touch: id=%d (%d, %d) action=%d", contactId, x, y, action);
	return JNI_TRUE;
}

JNIEXPORT jlongArray JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1transport_1snapshot(
    JNIEnv* env, jclass cls, jlong instance)
{
	WINPR_UNUSED(cls);
	freerdp* inst = (freerdp*)instance;
	if (!env || !inst || !inst->context)
		return nullptr;

	INT64 values[36] = { 0 };
	(void)freerdp_get_transport_snapshot(inst->context->rdp, values, ARRAYSIZE(values));
	jlongArray result = (*env)->NewLongArray(env, ARRAYSIZE(values));
	if (!result)
		return nullptr;
	(*env)->SetLongArrayRegion(env, result, 0, ARRAYSIZE(values), (const jlong*)values);
	return result;
}

JNIEXPORT jstring JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1jni_1version(JNIEnv* env, jclass cls)
{
	WINPR_UNUSED(cls);
	return jniNewStringUTF(env, FREERDP_JNI_VERSION, -1);
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1has_1h264(JNIEnv* env, jclass cls)
{
	H264_CONTEXT* ctx = h264_context_new(FALSE);
	if (!ctx)
		return JNI_FALSE;
	h264_context_free(ctx);
	return JNI_TRUE;
}

JNIEXPORT jboolean JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1has_1camera_1redirection(JNIEnv* env,
                                                                                   jclass cls)
{
	return freerdp_video_conversion_supported(FREERDP_VIDEO_FORMAT_NV12,
	                                          FREERDP_VIDEO_FORMAT_YUV420P)
	           ? JNI_TRUE
	           : JNI_FALSE;
}

JNIEXPORT jstring JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1version(JNIEnv* env, jclass cls)
{
	WINPR_UNUSED(cls);
	return jniNewStringUTF(env, freerdp_get_version_string(), -1);
}

JNIEXPORT jstring JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1build_1revision(JNIEnv* env,
                                                                               jclass cls)
{
	WINPR_UNUSED(cls);
	return jniNewStringUTF(env, freerdp_get_build_revision(), -1);
}

JNIEXPORT jstring JNICALL
Java_com_freerdp_freerdpcore_services_LibFreeRDP_freerdp_1get_1build_1config(JNIEnv* env,
                                                                             jclass cls)
{
	WINPR_UNUSED(cls);
	return jniNewStringUTF(env, freerdp_get_build_config(), -1);
}

jint JNI_OnLoad(JavaVM* vm, void* reserved)
{
	JNIEnv* env;
	setlocale(LC_ALL, "");
	WLog_DBG(TAG, "Setting up JNI environment...");

	/*
	    if (freerdp_handle_signals() != 0)
	    {
	        WLog_FATAL(TAG, "Failed to register signal handler");
	        return -1;
	    }
	*/
	if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK)
	{
		WLog_FATAL(TAG, "Failed to get the environment");
		return -1;
	}

	// Get SBCEngine activity class
	jclass activityClass = (*env)->FindClass(env, JAVA_LIBFREERDP_CLASS);

	if (!activityClass)
	{
		WLog_FATAL(TAG, "failed to get %s class reference", JAVA_LIBFREERDP_CLASS);
		return -1;
	}

	/* create global reference for class */
	gJavaActivityClass = (*env)->NewGlobalRef(env, activityClass);
	(*env)->DeleteLocalRef(env, activityClass);
	if (!gJavaActivityClass)
	{
		WLog_FATAL(TAG, "failed to create global class reference");
		if ((*env)->ExceptionCheck(env))
			(*env)->ExceptionClear(env);
		return JNI_ERR;
	}
	gOnPointerSetMethod =
	    (*env)->GetStaticMethodID(env, gJavaActivityClass, "OnPointerSet", "(J[IIIII)V");
	if (!gOnPointerSetMethod)
	{
		WLog_FATAL(TAG, "required OnPointerSet callback not found");
		if ((*env)->ExceptionCheck(env))
			(*env)->ExceptionClear(env);
		(*env)->DeleteGlobalRef(env, gJavaActivityClass);
		gJavaActivityClass = nullptr;
		return JNI_ERR;
	}
	gOnRailWindowUpdateMethod =
	    (*env)->GetStaticMethodID(env, gJavaActivityClass, "OnRailWindowUpdate", "(JJII[I)V");
	if (!gOnRailWindowUpdateMethod)
	{
		(*env)->ExceptionClear(env);
		WLog_WARN(TAG, "OnRailWindowUpdate method not found, RAIL window display disabled");
	}
	g_JavaVm = vm;
	const jint result = init_callback_environment(vm, env);
	if (result == JNI_ERR)
	{
		(*env)->DeleteGlobalRef(env, gJavaActivityClass);
		gJavaActivityClass = nullptr;
		g_JavaVm = nullptr;
	}
	return result;
}

void JNICALL JNI_OnUnload(JavaVM* vm, void* reserved)
{
	JNIEnv* env;
	WLog_DBG(TAG, "Tearing down JNI environment...");

	if ((*vm)->GetEnv(vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK)
	{
		WLog_FATAL(TAG, "Failed to get the environment");
		return;
	}

	if (gJavaActivityClass)
		(*env)->DeleteGlobalRef(env, gJavaActivityClass);
	gJavaActivityClass = nullptr;
	gOnPointerSetMethod = nullptr;
	gOnRailWindowUpdateMethod = nullptr;
	uninit_callback_environment(env);
	g_JavaVm = nullptr;
}
