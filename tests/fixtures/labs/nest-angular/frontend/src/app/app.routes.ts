import { Routes } from '@angular/router';
import { AdminComponent } from './admin.component';
import { ProfileComponent } from './profile.component';

export const routes: Routes = [
  { path: 'profile', component: ProfileComponent },
  { path: 'admin', component: AdminComponent },
];
