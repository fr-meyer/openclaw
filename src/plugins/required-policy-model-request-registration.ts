// Host metadata survives copies between native registry views. It cannot authorize a call.
const requiredPolicyRegistration = Symbol.for("openclaw.requiredPolicyModelRequestRegistration");

export function markRequiredPolicyModelRequestRegistration(registration: object): void {
  Object.defineProperty(registration, requiredPolicyRegistration, {
    value: true,
    enumerable: true,
  });
}

export function isRequiredPolicyModelRequestRegistration(registration: object): boolean {
  return Object.getOwnPropertyDescriptor(registration, requiredPolicyRegistration)?.value === true;
}
