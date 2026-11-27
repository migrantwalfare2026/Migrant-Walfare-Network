const {
  initializeTestEnvironment,
  assertFails,
  assertSucceeds,
} = require("@firebase/rules-unit-testing");
const { test, before, after, beforeEach } = require("node:test");
const fs = require("node:fs");

let testEnv;
const PROJECT_ID = process.env.GCP_PROJECT || "demo-no-project";
const ADMIN_UID = "admin_001";
const ADMIN_EMAIL = "khsarkarkamrul@gmail.com";
const ALICE_UID = "member_alice";
const BOB_UID = "member_bob";
const PENDING_UID = "member_pending";

const [emulatorHost, emulatorPortStr] = (process.env.FIRESTORE_EMULATOR_HOST || "127.0.0.1:8085").split(":");
const emulatorPort = parseInt(emulatorPortStr, 10);

const pastTime = () => new Date(Date.now() - 5000);

function validMemberPayload(uid, overrides = {}) {
  return {
    uid,
    memberId: "",
    fullName: "Alice Rahman",
    phoneNumber: "+8801712345678",
    email: "alice@example.com",
    dateOfBirth: "1992-05-14",
    permanentAddress: "Comilla, Bangladesh",
    currentAddress: "Riyadh, Saudi Arabia",
    hostCountry: "Saudi Arabia",
    occupation: "Technician",
    status: "pending",
    role: "member",
    joinedDate: "2026-11-26",
    createdAt: pastTime(),
    updatedAt: pastTime(),
    ...overrides,
  };
}

before(async () => {
  const rules = fs.readFileSync("./firestore.rules", "utf8");
  testEnv = await initializeTestEnvironment({
    projectId: PROJECT_ID,
    firestore: {
      rules,
      host: emulatorHost,
      port: emulatorPort,
    },
  });
});

after(async () => {
  if (testEnv) {
    await testEnv.cleanup();
  }
});

beforeEach(async () => {
  if (testEnv) {
    await testEnv.clearFirestore();
  }
});

async function seedAdminAndMembers() {
  await testEnv.withSecurityRulesDisabled(async (context) => {
    const db = context.firestore();
    await db.collection("admins").doc(ADMIN_UID).set({
      uid: ADMIN_UID,
      email: ADMIN_EMAIL,
      displayName: "Admin Kamrul",
      assignedBy: ADMIN_UID,
      createdAt: pastTime(),
    });
    await db.collection("members").doc(ALICE_UID).set(
      validMemberPayload(ALICE_UID, {
        memberId: "MWN-2026-0001",
        status: "active",
      })
    );
    await db.collection("members").doc(BOB_UID).set(
      validMemberPayload(BOB_UID, {
        memberId: "MWN-2026-0002",
        fullName: "Bob Hasan",
        phoneNumber: "+8801812345678",
        email: "bob@example.com",
        status: "active",
      })
    );
    await db.collection("members").doc(PENDING_UID).set(
      validMemberPayload(PENDING_UID, {
        fullName: "Pending Karim",
        phoneNumber: "+8801912345678",
        email: "pending@example.com",
        status: "pending",
      })
    );
  });
}

test("Unauthenticated users cannot read or write any collection", async () => {
  await seedAdminAndMembers();
  const unauthDb = testEnv.unauthenticatedContext().firestore();
  await assertFails(unauthDb.collection("members").doc(ALICE_UID).get());
  await assertFails(unauthDb.collection("notices").get());
  await assertFails(unauthDb.collection("transactions").get());
  await assertFails(unauthDb.collection("org_settings").doc("config").get());
});

test("Email spoofing with email_verified=false is denied admin access", async () => {
  const spoofDb = testEnv.authenticatedContext("spoof_uid", {
    email: ADMIN_EMAIL,
    email_verified: false,
  }).firestore();
  await assertFails(spoofDb.collection("members").get());
  await assertFails(spoofDb.collection("transactions").get());
});

test("Registration enforces pending status, member role, empty memberId, and phone uniqueness", async () => {
  const aliceDb = testEnv.authenticatedContext(ALICE_UID, {
    email: "alice@example.com",
    email_verified: true,
  }).firestore();

  // Duplicate phone index succeeds once, then fails for another user
  await assertSucceeds(
    aliceDb.collection("phone_index").doc("8801712345678").set({
      uid: ALICE_UID,
      phoneNumber: "+8801712345678",
      createdAt: pastTime(),
    })
  );
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  await assertFails(
    bobDb.collection("phone_index").doc("8801712345678").set({
      uid: BOB_UID,
      phoneNumber: "+8801712345678",
      createdAt: pastTime(),
    })
  );

  // Self-registration with status=active or role=admin must fail
  await assertFails(
    aliceDb.collection("members").doc(ALICE_UID).set(
      validMemberPayload(ALICE_UID, { status: "active" })
    )
  );
  await assertFails(
    aliceDb.collection("members").doc(ALICE_UID).set(
      validMemberPayload(ALICE_UID, { role: "admin" })
    )
  );
  // Shadow field injection must fail
  await assertFails(
    aliceDb.collection("members").doc(ALICE_UID).set(
      validMemberPayload(ALICE_UID, { isVerified: true })
    )
  );
  // Valid pending registration succeeds
  await assertSucceeds(
    aliceDb.collection("members").doc(ALICE_UID).set(validMemberPayload(ALICE_UID))
  );
  // Cannot self-escalate status to active
  await assertFails(
    aliceDb.collection("members").doc(ALICE_UID).update({
      status: "active",
      updatedAt: pastTime(),
    })
  );
  // Allowed profile fields update succeeds
  await assertSucceeds(
    aliceDb.collection("members").doc(ALICE_UID).update({
      occupation: "Senior Engineer",
      updatedAt: pastTime(),
    })
  );
});

test("Pending and cross-member isolation blocks unauthorized access", async () => {
  await seedAdminAndMembers();
  const pendingDb = testEnv.authenticatedContext(PENDING_UID).firestore();
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();

  // Pending member cannot read notices, meetings, or submit subscription
  await assertFails(pendingDb.collection("notices").get());
  await assertFails(pendingDb.collection("meetings").get());
  await assertFails(
    pendingDb.collection("subscriptions").doc("sub_1").set({
      userId: PENDING_UID,
      memberId: "",
      memberName: "Pending Karim",
      month: "2026-11",
      year: 2026,
      amount: 500,
      paymentMethod: "bkash",
      transactionId: "TXN999",
      paymentDate: "2026-11-26",
      receiptNumber: "RCP-1",
      status: "pending",
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );

  // Active member cannot list all members or read Bob's profile
  await assertFails(aliceDb.collection("members").get());
  await assertFails(aliceDb.collection("members").doc(BOB_UID).get());
  // Active member cannot read org ledger transactions or audit logs
  await assertFails(aliceDb.collection("transactions").get());
  await assertFails(aliceDb.collection("audit_logs").get());
});

test("Subscriptions, donations, and ledger follow role-based rules", async () => {
  await seedAdminAndMembers();
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const adminDb = testEnv.authenticatedContext(ADMIN_UID, {
    email: ADMIN_EMAIL,
    email_verified: true,
  }).firestore();

  // Member cannot submit pre-confirmed subscription
  await assertFails(
    aliceDb.collection("subscriptions").doc("sub_bad").set({
      userId: ALICE_UID,
      memberId: "MWN-2026-0001",
      memberName: "Alice Rahman",
      month: "2026-11",
      year: 2026,
      amount: 500,
      paymentMethod: "bkash",
      transactionId: "BK123456",
      paymentDate: "2026-11-26",
      receiptNumber: "RCP-2026-01",
      status: "confirmed",
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );

  // Member submits pending subscription
  await assertSucceeds(
    aliceDb.collection("subscriptions").doc("sub_1").set({
      userId: ALICE_UID,
      memberId: "MWN-2026-0001",
      memberName: "Alice Rahman",
      month: "2026-11",
      year: 2026,
      amount: 500,
      paymentMethod: "bkash",
      transactionId: "BK123456",
      paymentDate: "2026-11-26",
      receiptNumber: "RCP-2026-01",
      status: "pending",
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );

  // Member filtered query succeeds; unfiltered query fails; Bob cannot read Alice's subscription
  await assertSucceeds(aliceDb.collection("subscriptions").where("userId", "==", ALICE_UID).get());
  await assertFails(aliceDb.collection("subscriptions").get());
  await assertFails(bobDb.collection("subscriptions").doc("sub_1").get());

  // Member cannot confirm their own subscription
  await assertFails(
    aliceDb.collection("subscriptions").doc("sub_1").update({
      status: "confirmed",
      updatedAt: pastTime(),
    })
  );

  // Admin confirms subscription, records ledger income, and writes immutable audit log
  await assertSucceeds(
    adminDb.collection("subscriptions").doc("sub_1").update({
      status: "confirmed",
      verifiedByUid: ADMIN_UID,
      verifiedByName: "Admin Kamrul",
      updatedAt: pastTime(),
    })
  );
  await assertSucceeds(
    adminDb.collection("transactions").doc("tx_1").set({
      type: "income",
      category: "subscription",
      amount: 500,
      description: "Monthly subscription MWN-2026-0001 (2026-11)",
      txDate: "2026-11-26",
      relatedRefId: "sub_1",
      recordedByUid: ADMIN_UID,
      recordedByName: "Admin Kamrul",
      voided: false,
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );
  await assertSucceeds(
    adminDb.collection("audit_logs").doc("log_1").set({
      actorUid: ADMIN_UID,
      actorName: "Admin Kamrul",
      action: "CONFIRM_SUBSCRIPTION",
      targetType: "subscription",
      targetId: "sub_1",
      details: "Confirmed 500 BDT for MWN-2026-0001",
      createdAt: pastTime(),
    })
  );
  // Audit logs cannot be modified or deleted even by Admin
  await assertFails(
    adminDb.collection("audit_logs").doc("log_1").update({ details: "tampered" })
  );
  await assertFails(adminDb.collection("audit_logs").doc("log_1").delete());
});

test("Chat, Notices, Meetings, and Help Requests enforce active membership and ownership", async () => {
  await seedAdminAndMembers();
  const aliceDb = testEnv.authenticatedContext(ALICE_UID).firestore();
  const bobDb = testEnv.authenticatedContext(BOB_UID).firestore();
  const adminDb = testEnv.authenticatedContext(ADMIN_UID, {
    email: ADMIN_EMAIL,
    email_verified: true,
  }).firestore();

  // Admin posts notice; active member reads; member cannot create notice
  await assertSucceeds(
    adminDb.collection("notices").doc("notice_1").set({
      title: "Monthly Meeting",
      body: "Annual welfare meeting this Friday.",
      category: "meeting",
      authorUid: ADMIN_UID,
      authorName: "Admin Kamrul",
      pinned: true,
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );
  await assertSucceeds(aliceDb.collection("notices").get());
  await assertFails(
    aliceDb.collection("notices").doc("notice_2").set({
      title: "Fake",
      body: "Fake notice",
      category: "general",
      authorUid: ALICE_UID,
      authorName: "Alice",
      pinned: false,
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );

  // Alice chats with Admin; Bob cannot read Alice's chat thread or messages
  await assertSucceeds(
    aliceDb.collection("chats").doc(ALICE_UID).set({
      memberUid: ALICE_UID,
      memberName: "Alice Rahman",
      memberId: "MWN-2026-0001",
      lastMessage: "Need passport help",
      lastSenderRole: "member",
      unreadByAdmin: 1,
      unreadByMember: 0,
      updatedAt: pastTime(),
    })
  );
  await assertSucceeds(
    aliceDb.collection("chats").doc(ALICE_UID).collection("messages").doc("msg_1").set({
      memberUid: ALICE_UID,
      senderUid: ALICE_UID,
      senderName: "Alice Rahman",
      senderRole: "member",
      text: "Need passport help",
      attachmentType: "none",
      readByAdmin: false,
      readByMember: true,
      createdAt: pastTime(),
    })
  );
  await assertFails(bobDb.collection("chats").doc(ALICE_UID).get());
  await assertFails(bobDb.collection("chats").doc(ALICE_UID).collection("messages").get());

  // Admin can list all chats and reply to Alice
  await assertSucceeds(adminDb.collection("chats").get());
  await assertSucceeds(
    adminDb.collection("chats").doc(ALICE_UID).collection("messages").doc("msg_2").set({
      memberUid: ALICE_UID,
      senderUid: ADMIN_UID,
      senderName: "Admin Kamrul",
      senderRole: "admin",
      text: "We are reviewing your case.",
      attachmentType: "none",
      readByAdmin: true,
      readByMember: false,
      createdAt: pastTime(),
    })
  );

  // Help request lifecycle
  await assertSucceeds(
    aliceDb.collection("help_requests").doc("help_1").set({
      userId: ALICE_UID,
      memberId: "MWN-2026-0001",
      memberName: "Alice Rahman",
      requestType: "help",
      category: "Medical",
      title: "Hospital support needed",
      description: "Need urgent medical assistance in Riyadh.",
      contactInfo: "+8801712345678",
      status: "pending",
      createdAt: pastTime(),
      updatedAt: pastTime(),
    })
  );
  await assertSucceeds(aliceDb.collection("help_requests").where("userId", "==", ALICE_UID).get());
  await assertFails(bobDb.collection("help_requests").doc("help_1").get());
  await assertSucceeds(
    adminDb.collection("help_requests").doc("help_1").update({
      status: "approved",
      adminNote: "Approved 5000 BDT medical aid",
      updatedAt: pastTime(),
    })
  );
});
