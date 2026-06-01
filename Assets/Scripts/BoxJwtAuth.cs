using System;
using System.Collections;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.OpenSsl;
using UnityEngine;
using UnityEngine.Networking;

public static class BoxJwtAuth
{
    private const string TokenUrl = "https://api.box.com/oauth2/token";
    private const string UsersMeUrl = "https://api.box.com/2.0/users/me";

    public static IEnumerator AuthenticateAndVerify(Action<BoxAuthProgress> onProgress, Action<BoxAuthResult> onCompleted)
    {
        if (!TryLoadConfig(out var config, out var settings, out var loadError))
        {
            onCompleted(new BoxAuthResult(false, loadError, null, null, null));
            yield break;
        }

        onProgress(new BoxAuthProgress("Loaded Box config", "Preparing JWT assertion..."));

        string assertion;

        try
        {
            assertion = CreateJwtAssertion(config);
        }
        catch (Exception exception)
        {
            onCompleted(new BoxAuthResult(false, $"JWT creation failed: {exception.Message}", null, null, null));
            yield break;
        }

        onProgress(new BoxAuthProgress("Requesting access token", "POST /oauth2/token"));

        using var tokenRequest = CreateTokenRequest(config, assertion);
        yield return tokenRequest.SendWebRequest();

        if (!IsSuccess(tokenRequest))
        {
            onCompleted(new BoxAuthResult(false, FormatUnityWebRequestError("Token request failed", tokenRequest), null, null, null));
            yield break;
        }

        var tokenResponse = JsonUtility.FromJson<BoxTokenResponse>(tokenRequest.downloadHandler.text);
        if (tokenResponse == null || string.IsNullOrWhiteSpace(tokenResponse.access_token))
        {
            onCompleted(new BoxAuthResult(false, "Token response did not contain an access token.", null, null, tokenRequest.downloadHandler.text));
            yield break;
        }

        onProgress(new BoxAuthProgress("Token acquired", "GET /users/me"));

        using var meRequest = UnityWebRequest.Get(UsersMeUrl);
        meRequest.SetRequestHeader("Authorization", $"Bearer {tokenResponse.access_token}");
        yield return meRequest.SendWebRequest();

        if (!IsSuccess(meRequest))
        {
            onCompleted(new BoxAuthResult(false, FormatUnityWebRequestError("Verification request failed", meRequest), tokenResponse.access_token, null, meRequest.downloadHandler.text));
            yield break;
        }

        var user = JsonUtility.FromJson<BoxUserMeResponse>(meRequest.downloadHandler.text);
        if (user == null || string.IsNullOrWhiteSpace(user.id))
        {
            onCompleted(new BoxAuthResult(false, "`users/me` returned an unexpected payload.", tokenResponse.access_token, null, meRequest.downloadHandler.text));
            yield break;
        }

        BoxFolderResponse folder = null;

        if (!string.IsNullOrWhiteSpace(settings.targetFolderId))
        {
            onProgress(new BoxAuthProgress("User verified", $"GET /folders/{settings.targetFolderId}"));

            using var folderRequest = UnityWebRequest.Get($"https://api.box.com/2.0/folders/{settings.targetFolderId}?fields=id,name,type");
            folderRequest.SetRequestHeader("Authorization", $"Bearer {tokenResponse.access_token}");
            yield return folderRequest.SendWebRequest();

            if (!IsSuccess(folderRequest))
            {
                onCompleted(new BoxAuthResult(false, FormatUnityWebRequestError("Target folder verification failed", folderRequest), tokenResponse.access_token, user, folderRequest.downloadHandler.text));
                yield break;
            }

            folder = JsonUtility.FromJson<BoxFolderResponse>(folderRequest.downloadHandler.text);
        }

        onCompleted(new BoxAuthResult(true, "Authentication and API verification succeeded.", tokenResponse.access_token, user, null, folder));
    }

    private static bool TryLoadConfig(out BoxConfig config, out BoxRuntimeSettings settings, out string error)
    {
        config = null;
        settings = new BoxRuntimeSettings();
        error = null;

        var configAsset = Resources.Load<TextAsset>("Box/box-config");
        if (configAsset == null)
        {
            error = "Missing `Assets/Resources/Box/box-config.json`. Copy your Box JWT config there for the auth spike.";
            return false;
        }

        config = JsonUtility.FromJson<BoxConfig>(configAsset.text);
        if (config == null || config.boxAppSettings == null || config.boxAppSettings.appAuth == null)
        {
            error = "`box-config.json` could not be parsed. Make sure it is the Box Developer Console JWT config file.";
            return false;
        }

        if (string.IsNullOrWhiteSpace(config.boxAppSettings.clientID) ||
            string.IsNullOrWhiteSpace(config.boxAppSettings.clientSecret) ||
            string.IsNullOrWhiteSpace(config.boxAppSettings.appAuth.privateKey) ||
            string.IsNullOrWhiteSpace(config.boxAppSettings.appAuth.passphrase) ||
            string.IsNullOrWhiteSpace(config.boxAppSettings.appAuth.publicKeyID) ||
            string.IsNullOrWhiteSpace(config.enterpriseID))
        {
            error = "`box-config.json` is missing one or more required Box JWT fields.";
            return false;
        }

        var settingsAsset = Resources.Load<TextAsset>("Box/box-settings");
        if (settingsAsset != null)
        {
            settings = JsonUtility.FromJson<BoxRuntimeSettings>(settingsAsset.text) ?? new BoxRuntimeSettings();
        }

        return true;
    }

    private static string CreateJwtAssertion(BoxConfig config)
    {
        var headerJson = JsonUtility.ToJson(new JwtHeaderPayload
        {
            alg = "RS512",
            typ = "JWT",
            kid = config.boxAppSettings.appAuth.publicKeyID
        });

        var payloadJson = JsonUtility.ToJson(new JwtClaimsPayload
        {
            iss = config.boxAppSettings.clientID,
            sub = config.enterpriseID,
            box_sub_type = "enterprise",
            aud = TokenUrl,
            jti = CreateJti(),
            exp = DateTimeOffset.UtcNow.ToUnixTimeSeconds() + 45
        });

        var encodedHeader = Base64UrlEncode(Encoding.UTF8.GetBytes(headerJson));
        var encodedPayload = Base64UrlEncode(Encoding.UTF8.GetBytes(payloadJson));
        var signingInput = $"{encodedHeader}.{encodedPayload}";
        var signature = Sign(signingInput, config.boxAppSettings.appAuth.privateKey, config.boxAppSettings.appAuth.passphrase);
        return $"{signingInput}.{Base64UrlEncode(signature)}";
    }

    private static byte[] Sign(string signingInput, string encryptedPrivateKeyPem, string passphrase)
    {
        using var rsa = CreateRsa(encryptedPrivateKeyPem, passphrase);
        return rsa.SignData(Encoding.UTF8.GetBytes(signingInput), HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
    }

    private static RSA CreateRsa(string encryptedPrivateKeyPem, string passphrase)
    {
        using var stringReader = new StringReader(encryptedPrivateKeyPem);
        var pemReader = new PemReader(stringReader, new StaticPasswordFinder(passphrase));
        var pemObject = pemReader.ReadObject();

        var privateKey = pemObject switch
        {
            AsymmetricCipherKeyPair keyPair => (RsaPrivateCrtKeyParameters)keyPair.Private,
            RsaPrivateCrtKeyParameters keyParameters => keyParameters,
            _ => throw new InvalidOperationException($"Unsupported Box private key type: {pemObject?.GetType().FullName ?? "null"}")
        };

        var parameters = new RSAParameters
        {
            Modulus = privateKey.Modulus.ToByteArrayUnsigned(),
            Exponent = privateKey.PublicExponent.ToByteArrayUnsigned(),
            P = privateKey.P.ToByteArrayUnsigned(),
            Q = privateKey.Q.ToByteArrayUnsigned(),
            D = ToFixedSize(privateKey.Exponent, privateKey.Modulus.ToByteArrayUnsigned().Length),
            DP = ToFixedSize(privateKey.DP, privateKey.P.ToByteArrayUnsigned().Length),
            DQ = ToFixedSize(privateKey.DQ, privateKey.Q.ToByteArrayUnsigned().Length),
            InverseQ = ToFixedSize(privateKey.QInv, privateKey.Q.ToByteArrayUnsigned().Length)
        };

        var rsa = RSA.Create();
        rsa.ImportParameters(parameters);
        return rsa;
    }

    private static byte[] ToFixedSize(Org.BouncyCastle.Math.BigInteger value, int size)
    {
        var bytes = value.ToByteArrayUnsigned();
        if (bytes.Length == size)
        {
            return bytes;
        }

        if (bytes.Length > size)
        {
            throw new InvalidOperationException("RSA parameter size mismatch.");
        }

        var padded = new byte[size];
        Buffer.BlockCopy(bytes, 0, padded, size - bytes.Length, bytes.Length);
        return padded;
    }

    private static UnityWebRequest CreateTokenRequest(BoxConfig config, string assertion)
    {
        var body =
            $"grant_type={UnityWebRequest.EscapeURL("urn:ietf:params:oauth:grant-type:jwt-bearer")}" +
            $"&assertion={UnityWebRequest.EscapeURL(assertion)}" +
            $"&client_id={UnityWebRequest.EscapeURL(config.boxAppSettings.clientID)}" +
            $"&client_secret={UnityWebRequest.EscapeURL(config.boxAppSettings.clientSecret)}";

        var request = new UnityWebRequest(TokenUrl, UnityWebRequest.kHttpVerbPOST)
        {
            uploadHandler = new UploadHandlerRaw(Encoding.UTF8.GetBytes(body)),
            downloadHandler = new DownloadHandlerBuffer()
        };

        request.SetRequestHeader("Content-Type", "application/x-www-form-urlencoded");
        return request;
    }

    private static string CreateJti()
    {
        var bytes = new byte[32];
        using var random = RandomNumberGenerator.Create();
        random.GetBytes(bytes);
        return Base64UrlEncode(bytes);
    }

    private static string Base64UrlEncode(byte[] bytes)
    {
        return Convert.ToBase64String(bytes).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }

    private static bool IsSuccess(UnityWebRequest request)
    {
        return request.result == UnityWebRequest.Result.Success && request.responseCode >= 200 && request.responseCode <= 299;
    }

    private static string FormatUnityWebRequestError(string prefix, UnityWebRequest request)
    {
        var responseText = request.downloadHandler?.text;
        if (string.IsNullOrWhiteSpace(responseText))
        {
            return $"{prefix}: HTTP {request.responseCode} {request.error}";
        }

        return $"{prefix}: HTTP {request.responseCode} {request.error}\n{responseText}";
    }

    private sealed class StaticPasswordFinder : IPasswordFinder
    {
        private readonly char[] _password;

        public StaticPasswordFinder(string password)
        {
            _password = password.ToCharArray();
        }

        public char[] GetPassword()
        {
            return _password;
        }
    }

    [Serializable]
    private sealed class JwtHeaderPayload
    {
        public string alg;
        public string typ;
        public string kid;
    }

    [Serializable]
    private sealed class JwtClaimsPayload
    {
        public string iss;
        public string sub;
        public string box_sub_type;
        public string aud;
        public string jti;
        public long exp;
    }

    [Serializable]
    public sealed class BoxConfig
    {
        public BoxAppSettings boxAppSettings;
        public string enterpriseID;
    }

    [Serializable]
    public sealed class BoxAppSettings
    {
        public string clientID;
        public string clientSecret;
        public BoxAppAuth appAuth;
    }

    [Serializable]
    public sealed class BoxAppAuth
    {
        public string publicKeyID;
        public string privateKey;
        public string passphrase;
    }

    [Serializable]
    public sealed class BoxRuntimeSettings
    {
        public string targetFolderId;
    }

    [Serializable]
    private sealed class BoxTokenResponse
    {
        public string access_token;
        public int expires_in;
        public string token_type;
    }

    [Serializable]
    public sealed class BoxUserMeResponse
    {
        public string id;
        public string name;
        public string login;
    }

    [Serializable]
    public sealed class BoxFolderResponse
    {
        public string id;
        public string name;
        public string type;
    }
}

public readonly struct BoxAuthProgress
{
    public BoxAuthProgress(string headline, string detail)
    {
        Headline = headline;
        Detail = detail;
    }

    public string Headline { get; }
    public string Detail { get; }
}

public readonly struct BoxAuthResult
{
    public BoxAuthResult(bool success, string message, string accessToken, BoxJwtAuth.BoxUserMeResponse user, string rawErrorResponse, BoxJwtAuth.BoxFolderResponse folder = null)
    {
        Success = success;
        Message = message;
        AccessToken = accessToken;
        User = user;
        RawErrorResponse = rawErrorResponse;
        Folder = folder;
    }

    public bool Success { get; }
    public string Message { get; }
    public string AccessToken { get; }
    public BoxJwtAuth.BoxUserMeResponse User { get; }
    public string RawErrorResponse { get; }
    public BoxJwtAuth.BoxFolderResponse Folder { get; }
}
