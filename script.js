import { kyber, dilithium } from 'https://esm.sh/@noble/pqc@1.3.0';
import { x25519 } from 'https://esm.sh/@noble/curves@1.4.0/x25519';


const Platform = {
    State: {
        identity: null,
        vaults: new Map(),
        pendingPrivateVaults: new Map(),
        activeVaultId: null,
        callState: null,
        mediaRecorder: null,
    },
    
    Utils: {
        _textEncoder: new TextEncoder(),
        _textDecoder: new TextDecoder(),
        uint8ToB64: (arr) => btoa(String.fromCharCode.apply(null, arr)),
        b64ToUint8: (b64) => Uint8Array.from(atob(b64), c => c.charCodeAt(0)),
        uuid: () => self.crypto.randomUUID(),
        sanitizeHTML: (str) => str.replace(/</g, "&lt;").replace(/>/g, "&gt;"),
    },

    Identity: {
        async loadOrCreateIdentity() {
            await this.generateIdentity();
            Platform.UI.updateUserId(this.getUserId());
        },

        async generateIdentity() {
            Platform.UI.showSystemMessage("Generating new ephemeral PQC identity... this may take a moment.");
            const kemKeyPair = await kyber.p1024.generateKeyPair();
            const sigKeyPair = await dilithium.p5.generateKeyPair();
            Platform.UI.hideSystemMessage();

            Platform.State.identity = {
                kem: { pk: kemKeyPair.publicKey, sk: kemKeyPair.secretKey },
                sig: { pk: sigKeyPair.publicKey, sk: sigKeyPair.secretKey },
            };
        },

        getUserId: () => Platform.State.identity ? Platform.Utils.uint8ToB64(Platform.State.identity.sig.pk) : null,

        exportPublicBundle() {
            if (!Platform.State.identity) return null;
            return JSON.stringify({
                userId: this.getUserId(),
                kemKey: Platform.Utils.uint8ToB64(Platform.State.identity.kem.pk),
                sigKey: Platform.Utils.uint8ToB64(Platform.State.identity.sig.pk)
            });
        },
    },

    Crypto: {
        async kdf_rk(rk, dh_out) {
            const KDF_SALT = new Uint8Array(32); 
            const prk = await crypto.subtle.importKey('raw', rk, 'HKDF', false, ['deriveKey']);
            const derived = await crypto.subtle.deriveKey(
                { name: 'HKDF', salt: KDF_SALT, info: dh_out, hash: 'SHA-512' },
                prk, { name: 'HMAC', hash: 'SHA-512', length: 512 }, false, []
            );
            const derivedBytes = new Uint8Array(await crypto.subtle.exportKey('raw', await crypto.subtle.importKey('raw', derived, { name: 'HMAC', hash: 'SHA-512' }, false, ['sign'])));
            const new_rk = derivedBytes.slice(0, 32);
            const new_ck = derivedBytes.slice(32, 64);
            return { new_rk, new_ck };
        },

        async kdf_ck(ck) {
            const HMAC_MK_INFO = new Uint8Array([2]);
            const HMAC_CK_INFO = new Uint8Array([1]);
            const hmacKey = await crypto.subtle.importKey('raw', ck, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
            const mk_bytes = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, HMAC_MK_INFO));
            const next_ck = new Uint8Array(await crypto.subtle.sign('HMAC', hmacKey, HMAC_CK_INFO));
            const mk = await crypto.subtle.importKey('raw', mk_bytes.slice(0, 32), 'AES-GCM', true, ['encrypt', 'decrypt']);
            return { new_ck: next_ck, mk };
        },

        async encrypt(key, plaintext) {
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const plaintextBytes = Platform.Utils._textEncoder.encode(plaintext);
            const ciphertext = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, plaintextBytes);
            return {
                iv: Platform.Utils.uint8ToB64(iv),
                ct: Platform.Utils.uint8ToB64(new Uint8Array(ciphertext))
            };
        },

        async decrypt(key, encryptedPayload) {
            try {
                const iv = Platform.Utils.b64ToUint8(encryptedPayload.iv);
                const ciphertext = Platform.Utils.b64ToUint8(encryptedPayload.ct);
                const decrypted = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ciphertext);
                return Platform.Utils._textDecoder.decode(decrypted);
            } catch (e) {
                console.error("Decryption failed", e);
                return null;
            }
        },

        sign: async (data) => await dilithium.p5.sign(data, Platform.State.identity.sig.sk),
        verify: async (publicKey, signature, data) => await dilithium.p5.verify(signature, data, publicKey),


        async call_hkdf(ikm, salt, info, outLen) {
            const base = await crypto.subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
            const bits = await crypto.subtle.deriveBits({ name:'HKDF', hash:'SHA-256', salt, info }, base, outLen * 8);
            return new Uint8Array(bits);
        },
        
        async call_kdf_ck(ck) {
            const out = await this.call_hkdf(ck, new Uint8Array(12), Platform.Utils._textEncoder.encode('ck->mk'), 64);
            const mkBytes = out.slice(0, 32);
            const nextCK = out.slice(32, 64);
            const mkKey = await crypto.subtle.importKey('raw', mkBytes, { name:'AES-GCM' }, false, ['encrypt','decrypt']);
            return { mkKey, nextCK };
        },

        async call_encrypt(key, data) {
            const iv = crypto.getRandomValues(new Uint8Array(12));
            const ciphertext = await crypto.subtle.encrypt({ name:'AES-GCM', iv }, key, data);
            return { iv: Platform.Utils.uint8ToB64(iv), ct: Platform.Utils.uint8ToB64(new Uint8Array(ciphertext)) };
        },

        async call_decrypt(key, iv_b64, ct_b64) {
            try {
                const iv = Platform.Utils.b64ToUint8(iv_b64);
                const ct = Platform.Utils.b64ToUint8(ct_b64);
                return new Uint8Array(await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct));
            } catch (e) {
                console.warn('Call audio decryption failed', e);
                return null;
            }
        },
    },

    Vaults: {
        async createPublicVault(name) {
            const sanitizedName = Platform.Utils.sanitizeHTML(name);
            const vaultId = Platform.Utils.uuid();
            const groupKey = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
            const keyJwk = await crypto.subtle.exportKey('jwk', groupKey);

            const invitePayload = { type: 'public', vId: vaultId, name: sanitizedName, key: keyJwk };
            const inviteCode = Platform.Utils.uint8ToB64(Platform.Utils._textEncoder.encode(JSON.stringify(invitePayload)));

            const newVault = {
                id: vaultId, name: `${sanitizedName} (Public)`, type: 'public', messages: [],
                key: groupKey, ownerId: Platform.Identity.getUserId(),
            };

            Platform.State.vaults.set(vaultId, newVault);
            Platform.UI.addVault(newVault);
            this.selectVault(vaultId);

            const alertContent = `
                Public vault created. Share this code with others to join.<br><br>
                <textarea readonly class="w-full p-2 mt-2 bg-gray-800 border border-gray-600 rounded-md font-mono text-xs" rows="5" onclick="this.select()">${inviteCode}</textarea>`;
            Platform.UI.showAlert("Public Vault Invitation", null, alertContent);
        },

        async createPrivateInvite(name) {
            const sanitizedName = Platform.Utils.sanitizeHTML(name);
            const inviteId = Platform.Utils.uuid();
            const invitePayload = {
                type: 'private',
                inviteId: inviteId,
                bundle: JSON.parse(Platform.Identity.exportPublicBundle())
            };
            const inviteCode = Platform.Utils.uint8ToB64(Platform.Utils._textEncoder.encode(JSON.stringify(invitePayload)));

            const pendingVault = { id: inviteId, name: `${sanitizedName} (Pending...)`, type: 'private_pending' };
            Platform.State.pendingPrivateVaults.set(inviteId, { name: sanitizedName });
            Platform.UI.addVault(pendingVault);
            
            const alertContent = `
                Private vault invite created for "${sanitizedName}". Send this one-time code to your peer.<br><br>
                <textarea readonly class="w-full p-2 mt-2 bg-gray-800 border border-gray-600 rounded-md font-mono text-xs" rows="5" onclick="this.select()">${inviteCode}</textarea><br>
                <small class="text-gray-400">This code is for one-time use only.</small>`;
            Platform.UI.showAlert("Private Vault Invitation", null, alertContent);
        },
        
        async joinVault(code, localName) {
            try {
                const decodedString = Platform.Utils._textDecoder.decode(Platform.Utils.b64ToUint8(code));
                const inviteData = JSON.parse(decodedString);
                
                if (inviteData.type === 'public') {
                    await this.joinPublicVault(inviteData);
                } else if (inviteData.type === 'private') {
                    await this.joinPrivateVault(inviteData, localName);
                } else {
                    throw new Error("Unknown invitation type.");
                }
            } catch (error) {
                console.error("Error joining vault:", error);
                Platform.UI.showAlert("Error Joining Vault", "Could not join vault. The invitation code may be invalid or corrupted.");
            }
        },

        async joinPublicVault(inviteData) {
            if (!inviteData.vId || !inviteData.name || !inviteData.key) throw new Error("Invalid public invite.");
            if (Platform.State.vaults.has(inviteData.vId)) {
                Platform.UI.showAlert("Already Joined", "You are already a member of this vault.");
                this.selectVault(inviteData.vId); return;
            }
            const key = await crypto.subtle.importKey('jwk', inviteData.key, { name: 'AES-GCM' }, true, ['encrypt', 'decrypt']);
            const sanitizedName = Platform.Utils.sanitizeHTML(inviteData.name);
            const newVault = {
                id: inviteData.vId, name: `${sanitizedName} (Public)`, type: 'public', messages: [],
                key: key, ownerId: null,
            };
            Platform.State.vaults.set(newVault.id, newVault);
            Platform.UI.addVault(newVault);
            this.selectVault(newVault.id);
            Platform.UI.showAlert("Success", `You have successfully joined the public vault: ${sanitizedName}.`);
        },

        async joinPrivateVault(inviteData, localName) {
            const { inviteId, bundle } = inviteData;
            if (!inviteId || !bundle || !bundle.userId || !bundle.kemKey || !bundle.sigKey) throw new Error("Invalid private invite.");
            
            const peerKemPublicKey = Platform.Utils.b64ToUint8(bundle.kemKey);
            const { sharedSecret, ciphertext } = await kyber.p1024.encapsulate(peerKemPublicKey);

            const { new_rk, new_ck } = await Platform.Crypto.kdf_rk(sharedSecret, new Uint8Array());
            const ephemeralKeyPair = await kyber.p1024.generateKeyPair();
            
            const vaultName = localName || `Private with ${Platform.Utils.sanitizeHTML(bundle.userId.substring(0, 8))}...`;

            const newVault = {
                id: bundle.userId, name: vaultName, type: 'private', messages: [],
                peer: { id: bundle.userId, sigKey: Platform.Utils.b64ToUint8(bundle.sigKey), kemKey: peerKemPublicKey },
                RK: new_rk, CKs: new_ck, CKr: null, Ns: 0, Nr: 0, PN: 0,
                DHe_s: ephemeralKeyPair, DHe_r_pk: null,
                skipped_mks: new Map(),
                pending_init: { 
                    kyberCiphertext: ciphertext,
                    inviteId: inviteId,
                }
            };

            Platform.State.vaults.set(bundle.userId, newVault);
            Platform.UI.addVault(newVault);
            this.selectVault(bundle.userId);
            
            const firstMessage = `Hello! I've used your invite to create a secure vault.`;
            await this.sendMessage(firstMessage);
            Platform.UI.showAlert("Vault Created", `A secure vault has been created. Your first message has been sent to establish the connection.`);
        },

        async sendMessage(plaintext) {
            if (!Platform.State.activeVaultId) return;
            const vault = Platform.State.vaults.get(Platform.State.activeVaultId);
            if (!vault) return;
            
            let payload;
            if (vault.type === 'private') {
                const { new_ck, mk } = await Platform.Crypto.kdf_ck(vault.CKs);
                vault.CKs = new_ck;
                const encryptedContent = await Platform.Crypto.encrypt(mk, plaintext);

                const dataToSign = Platform.Utils.b64ToUint8(encryptedContent.ct);
                const signature = await Platform.Crypto.sign(dataToSign);

                payload = {
                    type: 'private-message', senderId: Platform.Identity.getUserId(),
                    signature: Platform.Utils.uint8ToB64(signature),
                    encryptedContent, Ns: vault.Ns,
                };
                vault.Ns++;

                if (vault.pending_init) {
                    payload.type = 'init-message';
                    payload.handshake = {
                        kyberCiphertext: Platform.Utils.uint8ToB64(vault.pending_init.kyberCiphertext),
                        senderBundle: JSON.parse(Platform.Identity.exportPublicBundle()),
                        ephemeralKemKey: Platform.Utils.uint8ToB64(vault.DHe_s.publicKey),
                        inviteId: vault.pending_init.inviteId,
                    };
                    delete vault.pending_init;
                } else {
                     payload.ephemeralKemKey = Platform.Utils.uint8ToB64(vault.DHe_s.publicKey);
                }
            } else { // Public vault
                const encryptedContent = await Platform.Crypto.encrypt(vault.key, plaintext);
                payload = {
                    type: 'public-message', vaultId: vault.id, senderId: Platform.Identity.getUserId(),
                    encryptedContent
                };
            }
            Platform.Network.sendMessage(payload);
            await this.addMessageToVault(vault.id, { text: plaintext, senderId: Platform.Identity.getUserId(), timestamp: new Date().toISOString() }, true);
        },

        async handleIncomingMessage(payload) {
            if (payload.type === 'init-message') await this.handleInitMessage(payload);
            else if (payload.type === 'private-message') await this.handlePrivateMessage(payload);
            else if (payload.type === 'public-message') await this.handlePublicMessage(payload);
        },

        async handleInitMessage(payload) {
            try {
                const { senderId, signature, encryptedContent, handshake } = payload;
                const { senderBundle, ephemeralKemKey, inviteId } = handshake;

                const pendingVault = Platform.State.pendingPrivateVaults.get(inviteId);
                if (!pendingVault) throw new Error("Received init for an unknown or used invite.");
                Platform.State.pendingPrivateVaults.delete(inviteId);
                Platform.UI.removeVault(inviteId);
                
                const kyberCiphertext = Platform.Utils.b64ToUint8(handshake.kyberCiphertext);
                
                const sharedSecret = await kyber.p1024.decapsulate(kyberCiphertext, Platform.State.identity.kem.sk);
                const { new_rk: rk1, new_ck: ckr } = await Platform.Crypto.kdf_rk(sharedSecret, new Uint8Array());
                
                const peerDHePublicKey = Platform.Utils.b64ToUint8(ephemeralKemKey);
                const ephemeralKeyPair = await kyber.p1024.generateKeyPair();
                const { sharedSecret: dh_ss, ciphertext: ratchetCiphertext } = await kyber.p1024.encapsulate(peerDHePublicKey);
                const { new_rk: rk2, new_ck: cks } = await Platform.Crypto.kdf_rk(rk1, dh_ss);

                const newVault = {
                    id: senderId, name: pendingVault.name, type: 'private', messages: [],
                    peer: { id: senderId, sigKey: Platform.Utils.b64ToUint8(senderBundle.sigKey), kemKey: Platform.Utils.b64ToUint8(senderBundle.kemKey) },
                    RK: rk2, CKs: cks, CKr: ckr, Ns: 0, Nr: 0, PN: 0,
                    DHe_s: ephemeralKeyPair, DHe_r_pk: peerDHePublicKey,
                    skipped_mks: new Map(),
                };
                
                const { new_ck: next_ckr, mk } = await Platform.Crypto.kdf_ck(newVault.CKr);
                newVault.CKr = next_ckr;
                newVault.Nr++;

                const dataToVerify = Platform.Utils.b64ToUint8(encryptedContent.ct);
                if (!await Platform.Crypto.verify(newVault.peer.sigKey, Platform.Utils.b64ToUint8(signature), dataToVerify)) throw new Error("Invalid signature on init message.");
                
                const plaintext = await Platform.Crypto.decrypt(mk, encryptedContent);
                if (plaintext === null) throw new Error("Decryption failed on init message.");

                Platform.State.vaults.set(senderId, newVault);
                Platform.UI.addVault(newVault);
                await this.addMessageToVault(senderId, { text: plaintext, senderId, timestamp: new Date().toISOString() }, false);
                
                const firstReply = `(Auto-reply) Secure session established. My ratchet key is on its way.`;
                const { new_ck: reply_cks, mk: reply_mk } = await Platform.Crypto.kdf_ck(newVault.CKs);
                newVault.CKs = reply_cks;
                const replyEncrypted = await Platform.Crypto.encrypt(reply_mk, firstReply);
                const replySignature = await Platform.Crypto.sign(Platform.Utils.b64ToUint8(replyEncrypted.ct));
                const replyPayload = {
                    type: 'private-message', senderId: Platform.Identity.getUserId(),
                    signature: Platform.Utils.uint8ToB64(replySignature),
                    encryptedContent: replyEncrypted, Ns: newVault.Ns,
                    ephemeralKemKey: Platform.Utils.uint8ToB64(newVault.DHe_s.publicKey),
                    ratchetCiphertext: Platform.Utils.uint8ToB64(ratchetCiphertext)
                };
                newVault.Ns++;
                Platform.Network.sendMessage(replyPayload);
                await this.addMessageToVault(senderId, { text: firstReply, senderId: Platform.Identity.getUserId(), timestamp: new Date().toISOString() }, true);

            } catch (error) {
                console.error("Failed to establish secure session:", error);
                Platform.UI.showAlert("Security Alert", `Failed to establish secure session. A peer may be malicious or the invite was invalid.`);
            }
        },
        
        async handlePrivateMessage(payload) {
            const { senderId, signature, encryptedContent, Ns, ephemeralKemKey, ratchetCiphertext } = payload;
            const vault = Platform.State.vaults.get(senderId);
            if (!vault) return;

            try {
                let peerDHePublicKey = ephemeralKemKey ? Platform.Utils.b64ToUint8(ephemeralKemKey) : null;
                if (peerDHePublicKey && (!vault.DHe_r_pk || Platform.Utils.uint8ToB64(peerDHePublicKey) !== Platform.Utils.uint8ToB64(vault.DHe_r_pk))) {
                    if(ratchetCiphertext) {
                        const ss_dh = await kyber.p1024.decapsulate(Platform.Utils.b64ToUint8(ratchetCiphertext), vault.DHe_s.secretKey);
                        const { new_rk, new_ck } = await Platform.Crypto.kdf_rk(vault.RK, ss_dh);
                        vault.RK = new_rk;
                        vault.CKs = new_ck;
                        vault.DHe_s = await kyber.p1024.generateKeyPair();
                    }
                    vault.DHe_r_pk = peerDHePublicKey;
                    const { sharedSecret: dh_ss, ciphertext: newRatchetCiphertext } = await kyber.p1024.encapsulate(vault.DHe_r_pk);
                    const { new_rk, new_ck } = await Platform.Crypto.kdf_rk(vault.RK, dh_ss);
                    vault.RK = new_rk;
                    vault.CKr = new_ck;
                    vault.Nr = 0;
                    vault.PN = vault.Ns;
                    vault.Ns = 0;
                    vault.skipped_mks.clear();

                     const ackMsg = `(Auto-reply) Ratchet key acknowledged.`;
                    const { new_ck: ack_ck, mk: ack_mk } = await Platform.Crypto.kdf_ck(vault.CKs);
                    vault.CKs = ack_ck;
                    const ackEncrypted = await Platform.Crypto.encrypt(ack_mk, ackMsg);
                    const ackSignature = await Platform.Crypto.sign(Platform.Utils.b64ToUint8(ackEncrypted.ct));
                    const ackPayload = {
                        type: 'private-message', senderId: Platform.Identity.getUserId(),
                        signature: Platform.Utils.uint8ToB64(ackSignature), encryptedContent: ackEncrypted,
                        Ns: vault.Ns, ephemeralKemKey: Platform.Utils.uint8ToB64(vault.DHe_s.publicKey),
                        ratchetCiphertext: Platform.Utils.uint8ToB64(newRatchetCiphertext)
                    };
                    vault.Ns++;
                    Platform.Network.sendMessage(ackPayload);
                    await this.addMessageToVault(senderId, { text: ackMsg, senderId: Platform.Identity.getUserId(), timestamp: new Date().toISOString() }, true);
                }

                if(vault.skipped_mks.has(Ns)) {
                    const { mk, sig, ct } = vault.skipped_mks.get(Ns);
                    const decrypted_plaintext = await Platform.Crypto.decrypt(mk, {ct});
                     if (decrypted_plaintext !== null) {
                        if(!Platform.Calls.handleCallMessage(decrypted_plaintext, vault.id)) {
                             await this.addMessageToVault(vault.id, { text: decrypted_plaintext, senderId, timestamp: new Date().toISOString() }, false);
                        }
                    }
                    vault.skipped_mks.delete(Ns);
                    return;
                }
                
                while(vault.Nr < Ns) {
                    const { new_ck, mk } = await Platform.Crypto.kdf_ck(vault.CKr);
                    vault.CKr = new_ck;
                    vault.skipped_mks.set(vault.Nr, {mk: mk, sig: null, ct: null});
                    vault.Nr++;
                }

                const { new_ck, mk } = await Platform.Crypto.kdf_ck(vault.CKr);
                vault.CKr = new_ck;
                vault.Nr++;
                
                const dataToVerify = Platform.Utils.b64ToUint8(encryptedContent.ct);
                if (!await Platform.Crypto.verify(vault.peer.sigKey, Platform.Utils.b64ToUint8(signature), dataToVerify)) throw new Error("Invalid signature.");
                
                const plaintext = await Platform.Crypto.decrypt(mk, encryptedContent);
                if (plaintext === null) throw new Error("Decryption failed.");

                if(!Platform.Calls.handleCallMessage(plaintext, vault.id)) {
                    await this.addMessageToVault(vault.id, { text: plaintext, senderId, timestamp: new Date().toISOString() }, false);
                }
            } catch (error) {
                console.error("Failed to process message:", error);
                Platform.UI.showAlert("Security Alert", `Could not process an incoming message.`);
            }
        },

        async handlePublicMessage(payload) {
             const { vaultId, senderId, encryptedContent } = payload;
             const vault = Platform.State.vaults.get(vaultId);
             if (!vault) return;

             const plaintext = await Platform.Crypto.decrypt(vault.key, encryptedContent);
             if (plaintext !== null) {
                await this.addMessageToVault(vault.id, { text: plaintext, senderId, timestamp: new Date().toISOString() }, false);
             } else {
                 console.warn("Could not decrypt public message in vault", vaultId);
             }
        },

        async addMessageToVault(vaultId, message, isSelf) {
            const vault = Platform.State.vaults.get(vaultId);
            if (vault) {
                const fullMessage = { ...message, self: isSelf };
                vault.messages.push(fullMessage);
                if (vaultId === Platform.State.activeVaultId) Platform.UI.displayMessage(fullMessage);
            }
        },

        selectVault(vaultId) {
            if (Platform.State.activeVaultId === vaultId) return;
            Platform.State.activeVaultId = vaultId;
            Platform.UI.renderChatView();
            Platform.UI.setActiveVaultInList(vaultId);
        },
    },

    Calls: {
        async startCall() {
            if (Platform.State.callState || !Platform.State.activeVaultId) return;
            const vaultId = Platform.State.activeVaultId;
            const vault = Platform.State.vaults.get(vaultId);
            if (!vault || vault.type !== 'private') return;

            const DHs = x25519.utils.generateKeyPair();
            Platform.State.callState = {
                vaultId: vaultId,
                status: 'offering',
                role: 'caller',
                DHs: DHs,
            };

            const offerPayload = {
                type: 'call-offer',
                dhsPub: Platform.Utils.uint8ToB64(DHs.publicKey),
            };
            
            await Platform.Vaults.sendMessage(JSON.stringify(offerPayload));
            Platform.UI.updateCallStatus('Ringing...', true);
            this.addCallSystemMessage(vaultId, 'Calling peer...');
        },

        async hangUp() {
            const { callState } = Platform.State;
            if (!callState) return;

            const hangupPayload = { type: 'call-hangup' };
            await Platform.Vaults.sendMessage(JSON.stringify(hangupPayload));
            this.cleanupCall('You hung up.');
        },

        handleCallMessage(plaintext, vaultId) {
            try {
                const msg = JSON.parse(plaintext);
                if (!msg.type || !msg.type.startsWith('call-')) return false;

                switch(msg.type) {
                    case 'call-offer': this.handleOffer(msg, vaultId); break;
                    case 'call-answer': this.handleAnswer(msg, vaultId); break;
                    case 'call-hangup': this.cleanupCall('Peer hung up.'); break;
                    case 'call-audio': this.handleAudio(msg, vaultId); break;
                }
                return true;
            } catch (e) {
                return false; // Not a JSON message for the call handler
            }
        },

        async handleOffer(offer, vaultId) {
            if (Platform.State.callState) { // Already in a call
                console.warn("Ignoring call offer while already in a call.");
                return;
            }

            const vault = Platform.State.vaults.get(vaultId);
            this.addCallSystemMessage(vaultId, `Incoming call from ${vault.name}...`);
            
            Platform.UI.showConfirmation("Incoming Call", `Accept call from peer in "${vault.name}"?`, async () => {
                const DHr = x25519.utils.generateKeyPair();
                const dh_out = x25519.getSharedSecret(DHr.secretKey, Platform.Utils.b64ToUint8(offer.dhsPub));
                const kdfOut = await Platform.Crypto.call_hkdf(new Uint8Array(32).fill(0), new Uint8Array(16), dh_out, 64);

                Platform.State.callState = {
                    vaultId: vaultId,
                    status: 'connected',
                    role: 'recipient',
                    DHs: null, DHr: DHr,
                    RK: kdfOut.slice(0, 32),
                    CKr: kdfOut.slice(32, 64),
                    CKs: null, Ns: 0, Nr: 0,
                };
                
                const answerPayload = { type: 'call-answer', dhrPub: Platform.Utils.uint8ToB64(DHr.publicKey) };
                await Platform.Vaults.sendMessage(JSON.stringify(answerPayload));

                Platform.UI.updateCallStatus('Connected', true);
                this.addCallSystemMessage(vaultId, 'Call connected.');
                this.startCaptureAndStream();

            }, () => {
                this.addCallSystemMessage(vaultId, 'Call declined.');
            });
        },

        async handleAnswer(answer, vaultId) {
            const { callState } = Platform.State;
            if (!callState || callState.role !== 'caller' || callState.status !== 'offering') return;

            const dh_out = x25519.getSharedSecret(callState.DHs.secretKey, Platform.Utils.b64ToUint8(answer.dhrPub));
            const kdfOut = await Platform.Crypto.call_hkdf(new Uint8Array(32).fill(0), new Uint8Array(16), dh_out, 64);
            
            callState.status = 'connected';
            callState.DHr_pk = Platform.Utils.b64ToUint8(answer.dhrPub);
            callState.RK = kdfOut.slice(0, 32);
            callState.CKs = kdfOut.slice(32, 64);
            callState.CKr = null;
            callState.Ns = 0;
            callState.Nr = 0;

            Platform.UI.updateCallStatus('Connected', true);
            this.addCallSystemMessage(vaultId, 'Call connected.');
            this.startCaptureAndStream();
        },

        async startCaptureAndStream() {
            if (Platform.State.mediaRecorder) return;
            try {
                const stream = await navigator.mediaDevices.getUserMedia({ audio: true });
                const mr = new MediaRecorder(stream, { mimeType: 'audio/webm;codecs=opus' });
                Platform.State.mediaRecorder = mr;

                mr.ondataavailable = async (ev) => {
                    if (!ev.data || ev.data.size === 0 || !Platform.State.callState) return;
                    
                    if (!Platform.State.callState.CKs) {

                        const ourNewDHs = x25519.utils.generateKeyPair();
                        const dh_out = x25519.getSharedSecret(ourNewDHs.secretKey, Platform.State.callState.DHr.publicKey);
                        const kdfOut = await Platform.Crypto.call_hkdf(Platform.State.callState.RK, new Uint8Array(16), dh_out, 64);
                        Platform.State.callState.RK = kdfOut.slice(0, 32);
                        Platform.State.callState.CKs = kdfOut.slice(32, 64);
                        Platform.State.callState.Ns = 0;
                        Platform.State.callState.DHs = ourNewDHs;
                    }

                    const { mkKey, nextCK } = await Platform.Crypto.call_kdf_ck(Platform.State.callState.CKs);
                    Platform.State.callState.CKs = nextCK;
                    
                    const audioData = await ev.data.arrayBuffer();
                    const encrypted = await Platform.Crypto.call_encrypt(mkKey, audioData);
                    const audioPayload = { type: 'call-audio', ...encrypted };

                    await Platform.Vaults.sendMessage(JSON.stringify(audioPayload));
                };

                mr.onstop = () => { stream.getTracks().forEach(t => t.stop()); Platform.State.mediaRecorder = null; };
                mr.start(250); // 250ms chunks
            } catch (e) {
                console.error("Microphone access failed:", e);
                this.cleanupCall("Microphone access denied.");
            }
        },

        async handleAudio(audioMsg, vaultId) {
            const { callState } = Platform.State;
            if (!callState || callState.vaultId !== vaultId) return;
            
            if(!callState.CKr){ // This should not happen if answer is handled correctly
                 console.error("Received audio before call was fully established for receiving.");
                 return;
            }
            
            const { mkKey, nextCK } = await Platform.Crypto.call_kdf_ck(callState.CKr);
            callState.CKr = nextCK;

            const decryptedData = await Platform.Crypto.call_decrypt(mkKey, audioMsg.iv, audioMsg.ct);
            if (decryptedData) {
                const blob = new Blob([decryptedData], { type: 'audio/webm' });
                const url = URL.createObjectURL(blob);
                const audio = new Audio(url);
                audio.play().catch(e => console.warn("Audio playback failed", e));
                audio.onended = () => URL.revokeObjectURL(url);
            }
        },

        cleanupCall(reason) {
            if (Platform.State.mediaRecorder && Platform.State.mediaRecorder.state !== 'inactive') {
                Platform.State.mediaRecorder.stop();
            }
            if(Platform.State.callState) {
                this.addCallSystemMessage(Platform.State.callState.vaultId, `Call ended. Reason: ${reason}`);
            }
            Platform.State.callState = null;
            Platform.UI.updateCallStatus(null, false);
        },
        
        addCallSystemMessage(vaultId, text) {
             Platform.Vaults.addMessageToVault(vaultId, { text, senderId: 'system', timestamp: new Date().toISOString() }, false);
        }
    },

    Network: {
        sendMessage(payload) {
            console.log("Sending Payload:", payload);
            setTimeout(() => Platform.Vaults.handleIncomingMessage(JSON.parse(JSON.stringify(payload))), 150);
        }
    },

    UI: {
        elements: {},
        init() {
            this.elements = {
                noVaultSelected: document.getElementById('no-vault-selected'),
                chatView: document.getElementById('chat-view'),
                chatHeaderTitle: document.getElementById('chat-header-title'),
                chatWindow: document.getElementById('chat-window'),
                currentUserId: document.getElementById('current-user-id'),
                createVaultBtn: document.getElementById('create-vault-btn'),
                joinVaultBtn: document.getElementById('join-vault-btn'),
                nukeBtn: document.getElementById('nuke-btn'),
                vaultList: document.getElementById('vault-list'),
                noVaultsMessage: document.getElementById('no-vaults-message'),
                messageInput: document.getElementById('message-input'),
                sendMessageBtn: document.getElementById('send-message-btn'),
                createVaultModal: document.getElementById('create-vault-modal'),
                createVaultForm: document.getElementById('create-vault-form'),
                vaultTypeSelect: document.getElementById('vault-type'),
                joinVaultModal: document.getElementById('join-vault-modal'),
                joinVaultForm: document.getElementById('join-vault-form'),
                joinVaultCodeInput: document.getElementById('join-vault-code'),
                joinPrivateVaultNameWrapper: document.getElementById('join-private-vault-name-wrapper'),
                joinPrivateVaultNameInput: document.getElementById('join-private-vault-name'),
                messageBoxModal: document.getElementById('message-box-modal'),
                messageBoxTitle: document.getElementById('message-box-title'),
                messageBoxContent: document.getElementById('message-box-content'),
                messageBoxButtons: document.getElementById('message-box-buttons'),
                messageBoxOk: document.getElementById('message-box-ok'),
                callBtn: document.getElementById('call-btn'),
                callStatus: document.getElementById('call-status'),
            };
            this.addEventListeners();
        },

        addEventListeners() {
            this.elements.createVaultBtn.onclick = () => this.showModal('create-vault-modal');
            this.elements.joinVaultBtn.onclick = () => this.showModal('join-vault-modal');
            this.elements.callBtn.onclick = () => {
                if(Platform.State.callState) Platform.Calls.hangUp();
                else Platform.Calls.startCall();
            };
            
            this.elements.nukeBtn.onclick = () => {
                if (confirm("ARE YOU SURE? This will permanently delete your ephemeral identity and all session data.")) {
                    window.location.reload();
                }
            };
            this.elements.sendMessageBtn.onclick = () => this.onSendMessage();
            this.elements.messageInput.onkeydown = (e) => {
                if (e.key === 'Enter' && !e.shiftKey) {
                    e.preventDefault(); this.onSendMessage();
                }
            };

            document.querySelectorAll('.modal-close').forEach(el => el.onclick = () => this.hideModal(el.closest('.modal').id));
            this.elements.messageBoxOk.onclick = () => this.hideModal('message-box-modal');
            window.onclick = (e) => { if (e.target.classList.contains('modal')) this.hideModal(e.target.id); };

            this.elements.createVaultForm.onsubmit = async (e) => {
                e.preventDefault();
                const name = e.target['vault-name'].value.trim();
                const type = this.elements.vaultTypeSelect.value;
                if (name) {
                    if (type === 'public') await Platform.Vaults.createPublicVault(name);
                    else if (type === 'private') await Platform.Vaults.createPrivateInvite(name);
                    this.hideModal('create-vault-modal'); e.target.reset();
                }
            };
            
            this.elements.joinVaultCodeInput.oninput = (e) => {
                try {
                    const decodedString = Platform.Utils._textDecoder.decode(Platform.Utils.b64ToUint8(e.target.value.trim()));
                    const inviteData = JSON.parse(decodedString);
                    this.elements.joinPrivateVaultNameWrapper.classList.toggle('hidden', inviteData.type !== 'private');
                } catch (err) {
                     this.elements.joinPrivateVaultNameWrapper.classList.add('hidden');
                }
            };

            this.elements.joinVaultForm.onsubmit = async (e) => {
                e.preventDefault();
                const code = this.elements.joinVaultCodeInput.value.trim();
                const localName = this.elements.joinPrivateVaultNameInput.value.trim();
                if (code) {
                    await Platform.Vaults.joinVault(code, localName);
                    this.hideModal('join-vault-modal');
                    e.target.reset();
                    this.elements.joinPrivateVaultNameWrapper.classList.add('hidden');
                }
            };
        },
        
        async onSendMessage() {
            const text = this.elements.messageInput.value.trim();
            if (text) {
                await Platform.Vaults.sendMessage(text);
                this.elements.messageInput.value = '';
            }
        },

        showModal(id) { document.getElementById(id).classList.add('show'); },
        hideModal(id) { document.getElementById(id).classList.remove('show'); },

        showAlert(title, textContent, htmlContent = null) {
            this.elements.messageBoxTitle.textContent = title;
            const contentEl = this.elements.messageBoxContent;
            contentEl.innerHTML = '';
            if (htmlContent) contentEl.innerHTML = htmlContent;
            else contentEl.textContent = textContent;
            
            this.elements.messageBoxButtons.innerHTML = '<button id="message-box-ok" class="mt-4 sidebar-btn">OK</button>';
            document.getElementById('message-box-ok').onclick = () => this.hideModal('message-box-modal');
            
            this.showModal('message-box-modal');
        },
        
        showConfirmation(title, text, onConfirm, onCancel) {
            this.elements.messageBoxTitle.textContent = title;
            this.elements.messageBoxContent.textContent = text;

            this.elements.messageBoxButtons.innerHTML = `
                <button id="confirm-btn" class="mt-4 sidebar-btn bg-green-600 hover:bg-green-700">Accept</button>
                <button id="cancel-btn" class="mt-4 sidebar-btn bg-red-600 hover:bg-red-700">Decline</button>
            `;
            document.getElementById('confirm-btn').onclick = () => { this.hideModal('message-box-modal'); onConfirm(); };
            document.getElementById('cancel-btn').onclick = () => { this.hideModal('message-box-modal'); if (onCancel) onCancel(); };

            this.showModal('message-box-modal');
        },
        
        showSystemMessage(text) {
            this.elements.noVaultSelected.querySelector('p').textContent = text;
        },
        
        hideSystemMessage() {
           this.elements.noVaultSelected.querySelector('p').textContent = "Select a vault to start chatting or create/join a new one.";
        },

        updateUserId(id) {
            if (!id) return;
            const sanitizedId = Platform.Utils.sanitizeHTML(id);
            this.elements.currentUserId.textContent = `${sanitizedId.substring(0, 16)}...`;
            this.elements.currentUserId.parentElement.title = `Full ID: ${sanitizedId}`;
        },

        addVault(vault) {
            this.elements.noVaultsMessage.classList.add('hidden');
            const item = document.createElement('div');
            item.className = 'vault-item';
            if (vault.type === 'private_pending') item.classList.add('pending');
            item.textContent = vault.name;
            item.dataset.vaultId = vault.id;
            if (vault.type !== 'private_pending') {
                item.onclick = () => Platform.Vaults.selectVault(vault.id);
            } else {
                item.style.cursor = 'default';
            }
            this.elements.vaultList.appendChild(item);
        },

        removeVault(vaultId) {
            const vaultItem = this.elements.vaultList.querySelector(`[data-vault-id="${vaultId}"]`);
            if(vaultItem) vaultItem.remove();
        },

        setActiveVaultInList(vaultId) {
            document.querySelectorAll('.vault-item').forEach(v => {
                v.classList.toggle('active', v.dataset.vaultId === vaultId);
            });
        },

        updateCallStatus(statusText, inCall) {
            const { callBtn, callStatus, messageInput, sendMessageBtn } = this.elements;
            if (inCall) {
                callBtn.textContent = 'Hang Up';
                callBtn.classList.remove('bg-green-600', 'hover:bg-green-700');
                callBtn.classList.add('bg-red-600', 'hover:bg-red-700');
                callStatus.textContent = statusText;
                callStatus.classList.remove('hidden');
                messageInput.disabled = true;
                sendMessageBtn.disabled = true;
            } else {
                callBtn.textContent = 'Start Call';
                callBtn.classList.remove('bg-red-600', 'hover:bg-red-700');
                callBtn.classList.add('bg-green-600', 'hover:bg-green-700');
                callStatus.classList.add('hidden');
                messageInput.disabled = false;
                sendMessageBtn.disabled = false;
            }
        },

        renderChatView() {
            const vault = Platform.State.vaults.get(Platform.State.activeVaultId);
            if (!vault) {
                this.elements.chatView.classList.add('hidden');
                this.elements.noVaultSelected.classList.remove('hidden');
                return;
            }

            this.elements.noVaultSelected.classList.add('hidden');
            this.elements.chatView.classList.remove('hidden');
            this.elements.chatHeaderTitle.textContent = vault.name;
            this.elements.chatWindow.innerHTML = '';
            if (vault.messages) vault.messages.forEach(msg => this.displayMessage(msg));

            const isPrivate = vault.type === 'private';
            this.elements.callBtn.classList.toggle('hidden', !isPrivate);
            if (!isPrivate && Platform.State.callState) Platform.Calls.cleanupCall('Switched to non-private vault.');
            if (isPrivate) this.updateCallStatus(null, false);
        },

        displayMessage(msg) {
            const div = document.createElement('div');
            let senderName, messageClass;
            
            const sanitizedSenderId = msg.senderId ? Platform.Utils.sanitizeHTML(msg.senderId) : 'system';
            const sanitizedText = Platform.Utils.sanitizeHTML(msg.text);

            if (sanitizedSenderId === 'system') {
                messageClass = 'system';
                senderName = 'System';
            } else {
                messageClass = msg.self ? 'self' : 'other';
                senderName = msg.self ? 'You' : `Peer (${sanitizedSenderId.substring(0, 8)}...)`;
            }
            div.className = `message ${messageClass}`;

            div.innerHTML = (messageClass === 'system') ? `<div class="message-content">${sanitizedText}</div>` : `
                <div class="message-sender">${senderName}</div>
                <div class="message-content">${sanitizedText}</div>
                <div class="message-timestamp">${new Date(msg.timestamp).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}</div>
            `;
            this.elements.chatWindow.appendChild(div);
            this.elements.chatWindow.scrollTop = this.elements.chatWindow.scrollHeight;
        },
    }
};

document.addEventListener('DOMContentLoaded', async () => {
    Platform.UI.init();
    await Platform.Identity.loadOrCreateIdentity();
});
