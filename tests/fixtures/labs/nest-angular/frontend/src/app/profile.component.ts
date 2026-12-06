// DELIBERATELY VULNERABLE LAB.
import { Component } from '@angular/core';
import { DomSanitizer, SafeHtml } from '@angular/platform-browser';

@Component({
  selector: 'app-profile',
  template: `<div [innerHTML]="bio"></div><button *ngIf="isAdmin">Delete user</button>`,
})
export class ProfileComponent {
  bio: SafeHtml;
  isAdmin = false;
  constructor(private sanitizer: DomSanitizer) {
    this.bio = this.sanitizer.bypassSecurityTrustHtml(new URLSearchParams(location.search).get('bio') || '');
  }
  saveSession(token: string) {
    localStorage.setItem('access_token', token);
  }
}
