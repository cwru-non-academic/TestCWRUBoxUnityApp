using UnityEngine;
using UnityEngine.UIElements;

[RequireComponent(typeof(UIDocument))]
public sealed class BoxAuthRuntimeBootstrap : MonoBehaviour
{
    private Label _titleLabel;
    private Label _headlineLabel;
    private Label _detailLabel;
    private bool _started;

    private void OnEnable()
    {
        var document = GetComponent<UIDocument>();
        var root = document.rootVisualElement;

        _titleLabel = root.Q<Label>("title-label");
        _headlineLabel = root.Q<Label>("file-content-label");
        _detailLabel = root.Q<Label>("debug-label");

        if (_titleLabel != null)
        {
            _titleLabel.text = "Box JWT Auth Spike";
        }

        if (_headlineLabel != null)
        {
            _headlineLabel.text = "Preparing Box authentication...";
        }

        if (_detailLabel != null)
        {
            _detailLabel.text = "Loading config and waiting to start auth test.";
        }
    }

    private void Start()
    {
        if (_started)
        {
            return;
        }

        _started = true;
        StartCoroutine(BoxJwtAuth.AuthenticateAndVerify(UpdateProgress, Complete));
    }

    private void UpdateProgress(BoxAuthProgress progress)
    {
        if (_headlineLabel != null)
        {
            _headlineLabel.text = progress.Headline;
        }

        if (_detailLabel != null)
        {
            _detailLabel.text = progress.Detail;
        }
    }

    private void Complete(BoxAuthResult result)
    {
        if (_headlineLabel != null)
        {
            _headlineLabel.text = result.Success ? "Box authentication succeeded." : "Box authentication failed.";
        }

        if (result.Success)
        {
            var userText = $"Service account: {result.User.name}\nLogin: {result.User.login}\nUser ID: {result.User.id}";
            if (result.Folder != null)
            {
                userText += $"\nFolder OK: {result.Folder.name} ({result.Folder.id})";
            }

            if (_detailLabel != null)
            {
                _detailLabel.text = userText;
            }

            Debug.Log($"[BoxAuth] {result.Message}\n{userText}");
            return;
        }

        if (_detailLabel != null)
        {
            _detailLabel.text = result.Message;
        }

        Debug.LogError($"[BoxAuth] {result.Message}");
    }
}
