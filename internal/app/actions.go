package app

// Actions composes all Usecase Actions exposed to driving adapters (CLI, future HTTP, future GUI).
type Actions struct {
	GeneratePassword        *GeneratePassword
	InitVault               *InitVault
	UnlockVault             *UnlockVault
	AddEntry                *AddEntry
	GetEntry                *GetEntry
	ListEntries             *ListEntries
	UpdateEntry             *UpdateEntry
	ArchiveEntry            *ArchiveEntry
	DeleteEntry             *DeleteEntry
	RestoreEntry            *RestoreEntry
	PurgeEntries            *PurgeEntries
	ListKeySlots            *ListKeySlots
	AddPasskeySlot          *AddPasskeySlot
	ChangeMasterPassword    *ChangeMasterPassword
	RemoveKeySlot           *RemoveKeySlot
	ExportSSHKey            *ExportSSHKey
	ResolveSecretReferences *ResolveSecretReferences
}
