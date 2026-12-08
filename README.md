# SteamBPF

**SteamBPF** stands for **SteamBypassFamilySharing**.

The original SteamBPF console interface controls the unchanged `SteamFamily.dll` from the supplied Super Family Sharing 2.0.1.0 executable. The previous independent sharing patches are not used. The original EXE and its key/token extraction, cloud comparison, download, and upload code are not included in the runnable package.

Click **RUN** to apply the selected settings. **Silent mode** and **Cold start** are checkboxes; **OPTIONS** provides the original sharing-protection and custom-name switches. The interface supports Chinese and English. Repeated execution reuses a compatible original control endpoint instead of reinstalling hooks. Original module status acknowledges settings, not successful game compatibility.

In theory, this may bypass the one-copy concurrent-play restriction. Second and subsequent players should run the tool before launching the game. Close the unmodified original program before use. Steam's own networking continues normally.

Use at your own risk. Memory modification does not guarantee account safety, and the author accepts no responsibility for losses or account restrictions. See [BUILD.md](BUILD.md) for packaging and validation details.
